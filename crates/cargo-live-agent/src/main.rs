mod cred;
mod hostkey;
mod job;
mod log;
mod mirror;
mod net;
mod runner;
mod server;
mod session;
mod settings;
mod tokens;
mod workspaces;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;

use settings::{Cli, Command, TokenCommand};
use tokens::TokenFile;

pub type Result<T, E = Box<dyn std::error::Error + Send + Sync>> = std::result::Result<T, E>;

fn main() -> ExitCode {
    let mut args = std::env::args_os();
    let argv0 = args.next().unwrap_or_default();
    let rest: Vec<_> = args.collect();
    if std::path::Path::new(&argv0).file_name()
        == Some(std::ffi::OsStr::new(cred::broker::DOCKER_HELPER_NAME))
    {
        return ExitCode::from(cred::helpers::docker_main(&rest) as u8);
    }
    if rest.first().is_some_and(|a| a == "__runner") {
        return ExitCode::from(runner::main(rest[1..].to_vec()) as u8);
    }
    if rest.first().is_some_and(|a| a == "__cred") {
        return ExitCode::from(cred::helpers::cred_main(&rest[1..]) as u8);
    }
    // Cargo runs credential providers as `<path> --cargo-plugin`; the
    // alias arguments (`__cred cargo`) arrive in the request's `args`.
    if rest.first().is_some_and(|a| a == "--cargo-plugin") {
        return ExitCode::from(cred::helpers::cred_main(&["cargo".into()]) as u8);
    }
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cargo-live-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve(args) => {
            let settings = settings::settings(&args)?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(serve(settings))
        }
        Command::Fingerprint(common) => {
            let paths = settings::paths(&common)?;
            let (key, generated) = hostkey::load_or_generate(&paths.host_key)?;
            if generated {
                eprintln!("generated host key {}", paths.host_key.display());
            }
            println!("{}", hostkey::fingerprint(&key)?);
            Ok(())
        }
        Command::Token(TokenCommand::Create { name, common }) => {
            let paths = settings::paths(&common)?;
            let mut file = TokenFile::load(&paths.tokens_file)?;
            let token = file.create(&name, log::now_rfc3339())?;
            file.save(&paths.tokens_file)?;
            eprintln!("created token {name:?}; it is shown only once:");
            println!("{token}");
            Ok(())
        }
        Command::Token(TokenCommand::List(common)) => {
            let paths = settings::paths(&common)?;
            let file = TokenFile::load(&paths.tokens_file)?;
            if file.tokens.is_empty() {
                eprintln!("no tokens in {}", paths.tokens_file.display());
            }
            for token in &file.tokens {
                println!("{}\t{}", token.name, token.created);
            }
            Ok(())
        }
        Command::Token(TokenCommand::Revoke { name, common }) => {
            let paths = settings::paths(&common)?;
            let mut file = TokenFile::load(&paths.tokens_file)?;
            file.revoke(&name)?;
            file.save(&paths.tokens_file)?;
            eprintln!("revoked token {name:?}; its workspaces are removed at the next GC pass");
            Ok(())
        }
        Command::Gc(args) => {
            let (paths, ttl) = settings::gc_settings(&args)?;
            let report = workspaces::gc(&paths.data_dir, &paths.tokens_file, ttl, args.dry_run);
            let verb = if args.dry_run {
                "would remove"
            } else {
                "removed"
            };
            for r in &report.removed {
                let size = cargo_live_proto::human_bytes(r.bytes);
                println!("{verb} {} ({}, {size})", r.what, r.why);
            }
            for busy in &report.busy {
                println!("skipped {busy}: in use");
            }
            for note in &report.notes {
                eprintln!("note: {note}");
            }
            for error in &report.errors {
                eprintln!("error: {error}");
            }
            println!("{}", report.summary(args.dry_run));
            match report.errors.len() {
                0 => Ok(()),
                n => Err(format!("{n} errors").into()),
            }
        }
        Command::Workspaces(common) => {
            let paths = settings::paths(&common)?;
            let list = workspaces::list(&paths.data_dir)?;
            if list.is_empty() {
                eprintln!("no workspaces in {}", paths.data_dir.display());
                return Ok(());
            }
            let width = list.iter().map(|w| w.token.len()).max().unwrap_or(0).max(5);
            println!(
                "{:width$}  WORKSPACE     {:>10}  LAST USED             BUSY",
                "TOKEN", "SIZE"
            );
            for w in &list {
                println!(
                    "{:width$}  {}  {:>10}  {:20}  {}",
                    w.token,
                    &w.id[..12],
                    cargo_live_proto::human_bytes(w.bytes),
                    w.last_used
                        .map_or("-".into(), cargo_live_proto::cred::format_rfc3339),
                    if w.busy { "yes" } else { "no" }
                );
            }
            Ok(())
        }
    }
}

const GC_INTERVAL: Duration = Duration::from_secs(3600);

/// Runs a GC pass at startup and then every [`GC_INTERVAL`].
async fn gc_loop(settings: settings::Settings) {
    let mut interval = tokio::time::interval(GC_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_notes = Vec::new();
    loop {
        interval.tick().await;
        let paths = settings.paths.clone();
        let ttl = settings.workspace_ttl;
        let report = match tokio::task::spawn_blocking(move || {
            workspaces::gc(&paths.data_dir, &paths.tokens_file, ttl, false)
        })
        .await
        {
            Ok(report) => report,
            Err(e) => {
                log!("workspace gc failed: {e}");
                continue;
            }
        };
        // Notes repeat on every pass; log them when they change.
        if report.notes != last_notes {
            for note in &report.notes {
                log!("workspace gc: {note}");
            }
            last_notes = report.notes.clone();
        }
        if !report.removed.is_empty() || !report.errors.is_empty() {
            log!("workspace gc: {}", report.summary(false));
        }
        for error in &report.errors {
            log!("workspace gc: {error}");
        }
    }
}

async fn serve(settings: settings::Settings) -> Result<()> {
    std::fs::create_dir_all(&settings.paths.data_dir)?;
    let (key, generated) = hostkey::load_or_generate(&settings.paths.host_key)?;
    if generated {
        log!("generated host key {}", settings.paths.host_key.display());
    }
    log!("host key fingerprint: {}", hostkey::fingerprint(&key)?);
    let tokens = TokenFile::load(&settings.paths.tokens_file)?;
    if tokens.tokens.is_empty() {
        log!(
            "warning: no tokens in {}; create one with `cargo-live-agent token create --name NAME`",
            settings.paths.tokens_file.display()
        );
    }
    let agent_exe = std::env::current_exe()?;
    let listener = tokio::net::TcpListener::bind(settings.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", settings.listen))?;
    log!(
        "cargo-live-agent {} listening on {} (data dir {}, max {} concurrent builds, max {} connections)",
        env!("CARGO_PKG_VERSION"),
        listener.local_addr()?,
        settings.paths.data_dir.display(),
        settings.max_concurrent_builds,
        settings.max_connections
    );
    log!(
        "build proxy direct connections: {}",
        if settings.network_direct.is_empty() {
            "none".to_owned()
        } else {
            let direct: Vec<&str> = settings.network_direct.iter().map(|p| p.as_str()).collect();
            direct.join(", ")
        }
    );
    match settings.workspace_ttl {
        Some(ttl) => log!(
            "workspaces unused for {} days are removed",
            ttl.as_secs() / 86400
        ),
        None => log!("workspaces are never removed for being unused"),
    }
    tokio::spawn(gc_loop(settings.clone()));
    let config = server::ssh_config(key);
    let shared = Arc::new(server::Shared::new(settings, agent_exe));
    server::serve(shared, config, listener).await
}
