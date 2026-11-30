use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

fn agent(args: &[&str], data: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cargo-live-agent"))
        .args(args)
        .arg("--data-dir")
        .arg(data)
        .env_remove("CARGO_LIVE_AGENT_CONFIG")
        .env_remove("CARGO_LIVE_AGENT_TOKENS_FILE")
        .env_remove("CARGO_LIVE_AGENT_HOST_KEY")
        .env_remove("CARGO_LIVE_AGENT_WORKSPACE_TTL_DAYS")
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn token_lifecycle() {
    let data = tempfile::tempdir().unwrap();
    let token = stdout(&agent(&["token", "create", "--name", "alice"], data.path()));
    let token = token.trim();
    assert!(token.starts_with("clt_"), "{token}");

    let duplicate = agent(&["token", "create", "--name", "alice"], data.path());
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("already exists"));

    let tokens_file = data.path().join("tokens.toml");
    let text = fs::read_to_string(&tokens_file).unwrap();
    assert!(!text.contains(token));
    let mode = fs::metadata(&tokens_file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let list = stdout(&agent(&["token", "list"], data.path()));
    assert!(list.starts_with("alice\t"), "{list}");
    let hash = text
        .lines()
        .find_map(|l| l.strip_prefix("sha256 = "))
        .unwrap()
        .trim_matches('"');
    assert!(!list.contains(hash), "list must not show hashes");

    stdout(&agent(&["token", "revoke", "--name", "alice"], data.path()));
    assert!(!agent(&["token", "revoke", "--name", "alice"], data.path())
        .status
        .success());
    assert_eq!(stdout(&agent(&["token", "list"], data.path())), "");
}

#[test]
fn fingerprint_is_stable() {
    let data = tempfile::tempdir().unwrap();
    let first = stdout(&agent(&["fingerprint"], data.path()));
    assert!(first.starts_with("SHA256:"), "{first}");
    assert_eq!(first, stdout(&agent(&["fingerprint"], data.path())));
    let mode = fs::metadata(data.path().join("host_key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn config_file_and_env_precedence() {
    let data = tempfile::tempdir().unwrap();
    fs::write(
        data.path().join("agent.toml"),
        "tokens_file = 'from-file.toml'\n",
    )
    .unwrap();
    stdout(&agent(&["token", "create", "--name", "a"], data.path()));
    assert!(data.path().join("from-file.toml").exists());

    // Environment beats the file.
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-live-agent"))
        .args(["token", "create", "--name", "b", "--data-dir"])
        .arg(data.path())
        .env(
            "CARGO_LIVE_AGENT_TOKENS_FILE",
            data.path().join("from-env.toml"),
        )
        .output()
        .unwrap();
    stdout(&output);
    assert!(data.path().join("from-env.toml").exists());

    // The flag beats the environment.
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-live-agent"))
        .args(["token", "create", "--name", "c", "--data-dir"])
        .arg(data.path())
        .arg("--tokens-file")
        .arg(data.path().join("from-flag.toml"))
        .env(
            "CARGO_LIVE_AGENT_TOKENS_FILE",
            data.path().join("from-env.toml"),
        )
        .output()
        .unwrap();
    stdout(&output);
    assert!(data.path().join("from-flag.toml").exists());
    let env_file = fs::read_to_string(data.path().join("from-env.toml")).unwrap();
    assert!(!env_file.contains("name = \"c\""));
}

#[test]
fn gc_and_workspaces() {
    let data = tempfile::tempdir().unwrap();
    stdout(&agent(&["token", "create", "--name", "alice"], data.path()));
    let workspace = |token: &str, id: char, age_days: u64| {
        let dir = data
            .path()
            .join("workspaces")
            .join(token)
            .join(id.to_string().repeat(64));
        fs::create_dir_all(dir.join("source")).unwrap();
        fs::write(dir.join("source/file"), vec![0u8; 8192]).unwrap();
        let age = std::time::Duration::from_secs(age_days * 86400);
        let time = std::time::SystemTime::now() - age;
        for file in ["lock", "last_used"] {
            let file = fs::File::create(dir.join(file)).unwrap();
            file.set_modified(time).unwrap();
        }
        dir
    };
    let fresh = workspace("alice", 'a', 1);
    let old = workspace("alice", 'b', 10);
    let revoked = workspace("bob", 'c', 1);
    // From before last-use stamps: kept, and stamped by the first real pass.
    let unstamped = workspace("alice", 'd', 100);
    fs::remove_file(unstamped.join("last_used")).unwrap();

    let list = stdout(&agent(&["workspaces"], data.path()));
    let lines: Vec<&str> = list.lines().collect();
    assert_eq!(lines.len(), 5, "{list}");
    assert!(lines[0].starts_with("TOKEN"), "{list}");
    assert!(lines[1].starts_with("alice  aaaaaaaaaaaa "), "{list}");
    assert!(lines[4].starts_with("bob    cccccccccccc "), "{list}");
    assert!(lines[1].ends_with("Z  no"), "{list}");
    assert!(lines[3].contains(" -  "), "{list}");

    // The config file's TTL applies; the flag beats it.
    fs::write(data.path().join("agent.toml"), "workspace_ttl_days = 7\n").unwrap();
    let dry = stdout(&agent(&["gc", "--dry-run"], data.path()));
    assert!(
        dry.contains("would remove alice/bbbbbbbbbbbb (unused"),
        "{dry}"
    );
    assert!(
        dry.contains("would remove bob/cccccccccccc (token revoked"),
        "{dry}"
    );
    assert!(dry.contains("would remove 2 workspaces"), "{dry}");
    assert!(old.exists() && revoked.exists());
    let dry = stdout(&agent(
        &["gc", "--dry-run", "--workspace-ttl-days", "30"],
        data.path(),
    ));
    assert!(!dry.contains("alice/"), "{dry}");

    let gc = stdout(&agent(&["gc"], data.path()));
    assert!(gc.contains("removed 2 workspaces"), "{gc}");
    assert!(fresh.exists() && !old.exists() && !revoked.exists());
    assert!(unstamped.join("last_used").exists());
    assert!(!data.path().join("workspaces/bob").exists());
    let list = stdout(&agent(&["workspaces"], data.path()));
    assert_eq!(list.lines().count(), 3, "{list}");
}
