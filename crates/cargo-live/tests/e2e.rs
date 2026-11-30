//! End-to-end tests: a real cargo-live-agent on 127.0.0.1, the real client,
//! and real Cargo builds of tiny projects.
#![cfg(unix)]

mod common;

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;

#[test]
fn run_executes_locally_from_the_local_cwd() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    let stdout = assert_success(&project.live(&["run", "--", "hello"]));
    let root = project.root.canonicalize().unwrap();
    assert_eq!(
        stdout.trim(),
        format!("{}|hello|{}", root.display(), root.display())
    );
    let ws = agent.workspace_dir(&project);
    assert!(ws.join("source/src/main.rs").exists());
    assert!(!ws.join("source/target").exists(), "local target synced");
    assert!(project.root.join("target/local-sentinel").exists());
    let err = stderr(&project.live(&["run"]));
    assert!(!err.contains("__runner"), "{err}");
}

#[test]
fn shim_intercepts_short_run_behind_global_options() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    let output = project.shim(&["-q", "r", "--", "x"]);
    let stdout = assert_success(&output);
    assert!(
        stdout.ends_with("|x|") || stdout.contains("|x|"),
        "{stdout}"
    );
    assert!(stderr(&output).contains("running cargo run remotely"));

    // Other commands go to the real Cargo.
    let version = assert_success(&project.shim(&["--version"]));
    assert!(version.starts_with("cargo "));
}

#[test]
fn check_emits_json_with_local_paths() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    fs::write(
        project.root.join("src/main.rs"),
        "fn main() { missing_function(); }\n",
    )
    .unwrap();
    let output = project.live(&["check", "--message-format=json"]);
    assert!(!output.status.success());
    let root = project.root.canonicalize().unwrap();
    let messages: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("stdout must be pure JSON"))
        .collect();
    let message = messages
        .iter()
        .find(|m| m["reason"] == "compiler-message")
        .expect("a compiler message");
    assert_eq!(
        message["manifest_path"],
        root.join("Cargo.toml").display().to_string()
    );
    assert_eq!(
        message["target"]["src_path"],
        root.join("src/main.rs").display().to_string()
    );
    let remote = agent.workspace_dir(&project).display().to_string();
    let text = serde_json::to_string(&messages).unwrap();
    assert!(!text.contains(&remote), "remote path leaked: {text}");
}

#[test]
fn wrong_token_is_rejected() {
    let agent = Agent::start();
    let mut project = Project::new(&agent);
    project.token = "clt_this-is-not-a-valid-token-at-all-xxxxxxxx".into();
    let output = project.live(&["run"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("rejected the token"),
        "{}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
    assert!(!agent.data.path().join("workspaces/tester").exists());
    assert!(agent.log().contains("authentication failed"));
}

#[test]
fn missing_token_points_at_login() {
    let agent = Agent::start();
    let mut project = Project::new(&agent);
    project.token = String::new();
    let output = project.live(&["run"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("cargo live login"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn login_saves_token_after_verification() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    let mut login = project
        .command(
            Path::new(env!("CARGO_BIN_EXE_cargo-live")),
            &["live", "login", &agent.addr],
        )
        .env_remove("CARGO_LIVE_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    writeln!(login.stdin.take().unwrap(), "{}", agent.token).unwrap();
    let output = login.wait_with_output().unwrap();
    assert_success(&output);
    let credentials = project
        .temp
        .path()
        .join("config/cargo-live/credentials.toml");
    assert!(fs::read_to_string(&credentials)
        .unwrap()
        .contains(&agent.token));

    // Now works without CARGO_LIVE_TOKEN.
    let run = project
        .command(
            Path::new(env!("CARGO_BIN_EXE_cargo-live")),
            &["live", "run", "--", "y"],
        )
        .env_remove("CARGO_LIVE_TOKEN")
        .output()
        .unwrap();
    assert!(assert_success(&run).contains("|y|"));

    let logout = project
        .command(
            Path::new(env!("CARGO_BIN_EXE_cargo-live")),
            &["live", "logout", &agent.addr],
        )
        .output()
        .unwrap();
    assert_success(&logout);
    assert!(!fs::read_to_string(&credentials)
        .unwrap()
        .contains(&agent.token));
}

#[test]
fn host_key_pin_and_known_hosts_mismatch_are_rejected_before_auth() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    let wrong = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    project.write_config(&agent.addr, Some(wrong));
    let output = project.live(&["run"]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("host key mismatch"), "{err}");
    assert!(err.contains(&agent.fingerprint()), "{err}");
    let log = agent.log();
    assert!(!log.contains("authentication"), "token was sent: {log}");

    // The correct pin works.
    project.write_config(&agent.addr, Some(&agent.fingerprint()));
    assert_success(&project.live(&["run"]));

    // Trust on first use, then a changed key is refused.
    project.write_config(&agent.addr, None);
    let first = project.live(&["run"]);
    assert_success(&first);
    assert!(stderr(&first).contains("trusting new host key"));
    let known_hosts = project.temp.path().join("config/cargo-live/known_hosts");
    let text = fs::read_to_string(&known_hosts).unwrap();
    assert!(text.contains(&agent.fingerprint()));
    fs::write(&known_hosts, format!("{} {wrong}\n", agent.addr)).unwrap();
    let output = project.live(&["run"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("host key mismatch"));
    assert!(stderr(&output).contains("known_hosts"));
}

#[test]
fn build_failure_does_not_run_a_stale_binary() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    assert_success(&project.live(&["run", "--", "first"]));
    fs::write(project.root.join("src/main.rs"), "fn main() { nope }\n").unwrap();
    let output = project.live(&["run", "--", "stale"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "stale binary ran");
    assert!(
        stderr(&output).contains("could not compile"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn incremental_sync_and_deletion() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    fs::write(project.root.join("extra.txt"), "x").unwrap();
    assert_success(&project.live(&["run"]));
    let source = agent.workspace_dir(&project).join("source");
    assert!(source.join("extra.txt").exists());

    // The project has no local Cargo.lock: the one Cargo generated remotely
    // is kept rather than deleted and re-resolved on every sync.
    assert!(source.join("Cargo.lock").exists());
    let second = project.live(&["run"]);
    assert_success(&second);
    assert!(
        stderr(&second).contains(": 0 files sent (0 B), 0 deleted"),
        "{}",
        stderr(&second)
    );
    assert!(stderr(&second).contains("executable unchanged"));

    fs::remove_file(project.root.join("extra.txt")).unwrap();
    assert_success(&project.live(&["run"]));
    assert!(!source.join("extra.txt").exists());
}

#[test]
fn runner_selects_default_run_among_multiple_binaries() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    fs::write(
        project.root.join("Cargo.toml"),
        "[package]\nname = 'multi'\nversion = '0.1.0'\nedition = '2021'\ndefault-run = 'second'\n\n\
         [[bin]]\nname = 'first'\npath = 'src/first.rs'\n\n[[bin]]\nname = 'second'\npath = 'src/second.rs'\n",
    )
    .unwrap();
    fs::remove_file(project.root.join("src/main.rs")).unwrap();
    fs::write(
        project.root.join("src/first.rs"),
        "fn main() { println!(\"first\"); }",
    )
    .unwrap();
    fs::write(
        project.root.join("src/second.rs"),
        "fn main() { println!(\"second {}\", std::env::args().nth(1).unwrap_or_default()); }",
    )
    .unwrap();
    assert_eq!(
        assert_success(&project.live(&["run", "--", "z"])).trim(),
        "second z"
    );
    assert_eq!(
        assert_success(&project.live(&["run", "--bin", "first"])).trim(),
        "first"
    );
}

/// Starts `cargo live run` and returns it once a stderr line contains
/// `marker`.
fn spawn_until(project: &Project, marker: &str) -> Child {
    spawn_live_until(project, &["run"], marker)
}

/// Starts `cargo live <args>` and returns it once a stderr line contains
/// `marker`.
fn spawn_live_until(project: &Project, args: &[&str], marker: &str) -> Child {
    let mut full = vec!["live"];
    full.extend_from_slice(args);
    let mut client = project
        .command(Path::new(env!("CARGO_BIN_EXE_cargo-live")), &full)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(client.stderr.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "client exited before {marker:?}"
        );
        if line.contains(marker) {
            break;
        }
        assert!(Instant::now() < deadline, "no {marker:?}");
    }
    // Keep draining stderr so the client never blocks on a full pipe.
    std::thread::spawn(move || std::io::copy(&mut reader, &mut std::io::sink()));
    client
}

#[test]
fn client_leaving_the_lock_queue_is_noticed_promptly() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    fs::write(
        project.root.join("build.rs"),
        "fn main() { std::thread::sleep(std::time::Duration::from_secs(120)); }\n",
    )
    .unwrap();
    let mut holder = spawn_until(&project, "Compiling fixture-app");
    let mut waiter = spawn_until(&project, "waiting for remote workspace lock");
    waiter.kill().unwrap();
    waiter.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !agent
        .log()
        .contains("client disconnected while waiting for the workspace lock")
    {
        assert!(
            Instant::now() < deadline,
            "agent did not notice:\n{}",
            agent.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    holder.kill().unwrap();
    holder.wait().unwrap();
}

#[test]
fn killing_the_client_mid_build_releases_the_lock() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    fs::write(
        project.root.join("build.rs"),
        "fn main() { std::thread::sleep(std::time::Duration::from_secs(120)); }\n",
    )
    .unwrap();
    // Wait until the remote build is running the slow build script.
    let mut client = spawn_until(&project, "Compiling fixture-app");
    std::thread::sleep(Duration::from_millis(500));
    client.kill().unwrap();
    client.wait().unwrap();

    fs::write(project.root.join("build.rs"), "fn main() {}\n").unwrap();
    let started = Instant::now();
    let output = project.live(&["run", "--", "after"]);
    assert!(assert_success(&output).contains("|after|"));
    assert!(
        started.elapsed() < Duration::from_secs(40),
        "second run took {:?}",
        started.elapsed()
    );
    assert!(
        agent.log().contains("client disconnected"),
        "{}",
        agent.log()
    );
}

fn cache_dir(project: &Project) -> std::path::PathBuf {
    let id = agent_workspace_id(project);
    project.temp.path().join("cache/cargo-live").join(id)
}

fn agent_workspace_id(project: &Project) -> String {
    let root = project.root.canonicalize().unwrap();
    cargo_live_proto::sha256_hex(root.as_os_str().as_encoded_bytes())
}

#[test]
fn clean_removes_the_remote_workspace_and_the_local_cache() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    assert_success(&project.live(&["run"]));
    let ws = agent.workspace_dir(&project);
    let cache = cache_dir(&project);
    assert!(ws.join("source/src/main.rs").exists());
    assert!(cache.is_dir());

    let dry = project.live(&["clean", "--dry-run"]);
    assert_success(&dry);
    assert!(
        stderr(&dry).contains("would remove the workspace from"),
        "{}",
        stderr(&dry)
    );
    assert!(ws.join("source/src/main.rs").exists() && cache.is_dir());

    let clean = project.live(&["clean"]);
    assert_success(&clean);
    let err = stderr(&clean);
    assert!(err.contains("removed the workspace from"), "{err}");
    assert!(err.contains("freed"), "{err}");
    assert!(!ws.exists(), "remote workspace still there");
    assert!(!cache.exists(), "local cache still there");
    assert!(
        fs::read_dir(ws.parent().unwrap()).unwrap().next().is_none(),
        "trash left behind"
    );
    let again = project.live(&["clean"]);
    assert!(
        stderr(&again).contains("nothing to remove on"),
        "{}",
        stderr(&again)
    );

    // The next run starts from scratch.
    let run = project.live(&["run", "--", "fresh"]);
    assert!(assert_success(&run).contains("|fresh|"));
    let err = stderr(&run);
    assert!(err.contains(": 3 files sent"), "{err}");
    assert!(err.contains("downloading executable"), "{err}");
    assert!(ws.join("source/src/main.rs").exists());
}

#[test]
fn clean_all_removes_every_workspace_of_the_token() {
    let agent = Agent::start();
    let first = Project::new(&agent);
    let mut second = Project::new(&agent);
    // Share the client's config and cache directories.
    second.env = vec![
        (
            "XDG_CONFIG_HOME".into(),
            first.temp.path().join("config").display().to_string(),
        ),
        (
            "XDG_CACHE_HOME".into(),
            first.temp.path().join("cache").display().to_string(),
        ),
    ];
    assert_success(&first.live(&["run"]));
    assert_success(&second.live(&["run"]));
    let (ws1, ws2) = (agent.workspace_dir(&first), agent.workspace_dir(&second));
    assert!(ws1.exists() && ws2.exists());

    let dry = first.live(&["clean", "--all", "--dry-run"]);
    assert!(
        stderr(&dry).contains("would remove 2 workspaces from"),
        "{}",
        stderr(&dry)
    );
    assert!(ws1.exists() && ws2.exists());

    // Binaries cached for another agent's workspace stay.
    let cache = first.temp.path().join("cache/cargo-live");
    let cached = [&first, &second].map(|p| cache.join(agent_workspace_id(p)));
    assert!(cached.iter().all(|d| d.is_dir()));
    let unrelated = cache.join("ab".repeat(32));
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(unrelated.join("bin"), "x").unwrap();

    // Outside any project: the agent is named, its key known from earlier runs.
    let outside = first
        .command(
            Path::new(env!("CARGO_BIN_EXE_cargo-live")),
            &["live", "clean", "--all", &agent.addr],
        )
        .current_dir(first.temp.path())
        .output()
        .unwrap();
    assert_success(&outside);
    assert!(
        stderr(&outside).contains("removed 2 workspaces from"),
        "{}",
        stderr(&outside)
    );
    assert!(
        stderr(&outside).contains("removed the local binary caches of 2 workspaces"),
        "{}",
        stderr(&outside)
    );
    assert!(!ws1.exists() && !ws2.exists());
    assert!(cached.iter().all(|d| !d.exists()));
    assert!(unrelated.join("bin").exists());
    // `clean <host>` without --all is refused.
    assert!(!first.live(&["clean", &agent.addr]).status.success());
}

#[test]
fn clean_waits_for_a_busy_workspace_and_clean_all_skips_it() {
    let agent = Agent::start();
    let project = Project::new(&agent);
    fs::write(
        project.root.join("build.rs"),
        "fn main() { std::thread::sleep(std::time::Duration::from_secs(120)); }\n",
    )
    .unwrap();
    let mut holder = spawn_until(&project, "Compiling fixture-app");
    let ws = agent.workspace_dir(&project);

    let all = project.live(&["clean", "--all"]);
    assert_success(&all);
    let err = stderr(&all);
    assert!(err.contains("nothing to remove on"), "{err}");
    assert!(err.contains("skipped 1 workspaces in use"), "{err}");
    assert!(ws.join("source/build.rs").exists());
    // A dry run does not wait either.
    let dry = project.live(&["clean", "--dry-run"]);
    let err = stderr(&dry);
    assert!(err.contains("skipped 1 workspaces in use"), "{err}");
    assert!(!err.contains("waiting"), "{err}");

    let mut clean = spawn_live_until(&project, &["clean"], "waiting for remote workspace lock");
    assert!(ws.exists(), "removed while busy");
    holder.kill().unwrap();
    holder.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    let status = loop {
        if let Some(status) = clean.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "clean did not finish");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success());
    assert!(!ws.exists());
}

#[test]
fn install_and_uninstall_shim() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    let shim_dir = data.join("cargo-live/shim");
    let live = |args: &[&str], path: &str| {
        Command::new(env!("CARGO_BIN_EXE_cargo-live"))
            .arg("live")
            .args(args)
            .env("XDG_DATA_HOME", &data)
            .env("PATH", path)
            .env("SHELL", "/bin/zsh")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let path = env::var("PATH").unwrap();

    let output = live(&["install-shim"], &path);
    assert_success(&output);
    let exe = Path::new(env!("CARGO_BIN_EXE_cargo-live"))
        .canonicalize()
        .unwrap();
    assert_eq!(fs::read_link(shim_dir.join("cargo")).unwrap(), exe);
    assert!(
        stderr(&output).contains("export PATH=\""),
        "{}",
        stderr(&output)
    );

    // With the shim first in PATH it reports that it is active.
    let shimmed = format!("{}:{path}", shim_dir.display());
    let output = live(&["install-shim"], &shimmed);
    assert!(
        stderr(&output).contains("already installed"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("first in PATH"),
        "{}",
        stderr(&output)
    );

    assert_success(&live(&["uninstall-shim"], &shimmed));
    assert!(!shim_dir.exists());
    assert!(live(&["install-shim", "extra"], &path).status.code() == Some(1));
}
