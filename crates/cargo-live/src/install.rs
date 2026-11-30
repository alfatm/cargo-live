//! `install-shim` / `uninstall-shim` manage the `cargo` PATH shim;
//! `install-vscode-shim` / `uninstall-vscode-shim` point rust-analyzer's
//! check-on-save at `cargo live check` in `.vscode/settings.json`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Map, Value};

use crate::{error, store, Result};

const OVERRIDE_KEY: &str = "rust-analyzer.check.overrideCommand";
const CHECK_COMMAND: [&str; 6] = [
    "cargo",
    "live",
    "check",
    "--workspace",
    "--all-targets",
    "--message-format=json",
];

pub fn no_args(args: &[OsString], command: &str) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(error(format!("usage: cargo live {command}")).into())
    }
}

fn shim_dir() -> Result<PathBuf> {
    Ok(store::data_dir()?.join("shim"))
}

pub fn install_shim(args: &[OsString]) -> Result<i32> {
    no_args(args, "install-shim")?;
    let exe = env::current_exe()?.canonicalize()?;
    let dir = shim_dir()?;
    let link = dir.join("cargo");
    fs::create_dir_all(&dir)?;
    let metadata = fs::symlink_metadata(&link);
    let existing = match metadata {
        Ok(md) if !md.file_type().is_symlink() => {
            return Err(error(format!(
                "{} exists and is not a symlink; remove it first",
                link.display()
            ))
            .into())
        }
        Ok(_) => Some(fs::read_link(&link)?),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if existing.as_deref() == Some(exe.as_path()) {
        eprintln!(
            "cargo-live: the shim is already installed: {} -> {}",
            link.display(),
            exe.display()
        );
    } else {
        // Replace an old link (e.g. to a moved binary) atomically.
        let tmp = dir.join(format!(".cargo.tmp{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        symlink(&exe, &tmp)?;
        fs::rename(&tmp, &link)?;
        eprintln!(
            "cargo-live: installed the shim: {} -> {}",
            link.display(),
            exe.display()
        );
    }

    let path: Vec<PathBuf> = env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect();
    let shim_dir = dir.canonicalize()?;
    let is_shim_dir = |p: &Path| p.canonicalize().is_ok_and(|p| p == shim_dir);
    let first_cargo = path.iter().find(|p| p.join("cargo").is_file());
    let shim_first = first_cargo.is_some_and(|p| is_shim_dir(p));
    let shim_in_path = path.iter().any(|p| is_shim_dir(p));
    if shim_first {
        eprintln!("cargo-live: the shim is first in PATH; `cargo run` in workspaces with .cargo/live.toml builds remotely");
    } else if shim_in_path {
        let other = first_cargo.map_or_else(
            || "another cargo".into(),
            |p| p.join("cargo").display().to_string(),
        );
        eprintln!(
            "cargo-live: warning: {other} comes before the shim in PATH; move {} in front of it",
            dir.display()
        );
    } else {
        eprintln!(
            "cargo-live: to enable it, put {} before the real Cargo in PATH:",
            dir.display()
        );
        eprintln!("  {}", path_hint(&dir));
        eprintln!("Already running shells and editors need a restart to see the new PATH.");
    }
    Ok(0)
}

/// How to prepend `dir` to PATH in the user's shell.
fn path_hint(dir: &Path) -> String {
    let home = env::var_os("HOME").map(PathBuf::from);
    let posix_dir = match home.as_deref().and_then(|h| dir.strip_prefix(h).ok()) {
        Some(rest) => format!("$HOME/{}", rest.display()),
        None => dir.display().to_string(),
    };
    let export = format!("export PATH=\"{posix_dir}:$PATH\"");
    let shell = env::var_os("SHELL").map(PathBuf::from);
    match shell
        .as_deref()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
    {
        Some("fish") => format!("fish_add_path --move \"{}\"   (run once)", dir.display()),
        Some("zsh") => format!("{export}   (add to ~/.zshrc)"),
        Some("bash") => format!("{export}   (add to ~/.bashrc)"),
        _ => format!("{export}   (add to your shell profile)"),
    }
}

pub fn uninstall_shim(args: &[OsString]) -> Result<i32> {
    no_args(args, "uninstall-shim")?;
    let dir = shim_dir()?;
    let link = dir.join("cargo");
    let metadata = fs::symlink_metadata(&link);
    match metadata {
        Ok(md) if !md.file_type().is_symlink() => {
            return Err(error(format!(
                "{} is not a symlink; not removing it",
                link.display()
            ))
            .into())
        }
        Ok(_) => {
            fs::remove_file(&link)?;
            // Only succeeds if the directory is empty now.
            let _ = fs::remove_dir(&dir);
            eprintln!("cargo-live: removed the shim {}", link.display());
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!("cargo-live: the shim is not installed ({})", link.display());
        }
        Err(e) => return Err(e.into()),
    }
    let in_path = env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|p| p == dir);
    if in_path {
        eprintln!("cargo-live: you can now remove {} from PATH", dir.display());
    }
    Ok(0)
}

pub fn install_vscode_shim(workspace: &Path, args: &[OsString]) -> Result<i32> {
    no_args(args, "install-vscode-shim")?;
    let has_config = workspace.join(".cargo/live.toml").is_file();
    if !has_config {
        eprintln!(
            "cargo-live: warning: no .cargo/live.toml in {}; `cargo live check` fails until you add one",
            workspace.display()
        );
    }
    let path = settings_path(workspace);
    let mut settings = read_settings(&path)?.unwrap_or_default();
    let wanted = Value::from(CHECK_COMMAND.to_vec());
    let previous = settings.insert(OVERRIDE_KEY.to_owned(), wanted.clone());
    if previous.as_ref() == Some(&wanted) {
        eprintln!(
            "cargo-live: {OVERRIDE_KEY} is already set in {}",
            path.display()
        );
        return Ok(0);
    }
    write_settings(&path, &settings)?;
    if let Some(previous) = previous {
        eprintln!("cargo-live: replaced the previous {OVERRIDE_KEY}: {previous}");
    }
    eprintln!(
        "cargo-live: set {OVERRIDE_KEY} in {}; rust-analyzer's check-on-save now runs `cargo live check`",
        path.display()
    );
    Ok(0)
}

pub fn uninstall_vscode_shim(workspace: &Path, args: &[OsString]) -> Result<i32> {
    no_args(args, "uninstall-vscode-shim")?;
    let path = settings_path(workspace);
    let Some(mut settings) = read_settings(&path)? else {
        eprintln!("cargo-live: {} does not exist", path.display());
        return Ok(0);
    };
    match settings.get(OVERRIDE_KEY) {
        None => {
            eprintln!(
                "cargo-live: {OVERRIDE_KEY} is not set in {}",
                path.display()
            );
            return Ok(0);
        }
        Some(value) if !is_cargo_live(value) => {
            eprintln!(
                "cargo-live: {OVERRIDE_KEY} in {} does not run cargo live ({value}); left unchanged",
                path.display()
            );
            return Ok(0);
        }
        Some(_) => {}
    }
    settings.shift_remove(OVERRIDE_KEY);
    if settings.is_empty() {
        fs::remove_file(&path)?;
        // Only succeeds if .vscode is empty now.
        let _ = fs::remove_dir(workspace.join(".vscode"));
        eprintln!(
            "cargo-live: removed {} (it had no other settings)",
            path.display()
        );
    } else {
        write_settings(&path, &settings)?;
        eprintln!("cargo-live: removed {OVERRIDE_KEY} from {}", path.display());
    }
    Ok(0)
}

fn is_cargo_live(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|a| a.len() >= 2 && a[0] == "cargo" && a[1] == "live")
}

fn settings_path(workspace: &Path) -> PathBuf {
    workspace.join(".vscode/settings.json")
}

/// Reads a settings file as plain JSON. VS Code also accepts comments and
/// trailing commas; such files are refused rather than rewritten without them.
fn read_settings(path: &Path) -> Result<Option<Map<String, Value>>> {
    let read = fs::read_to_string(path);
    let text = match read {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(format!("cannot read {}: {e}", path.display())).into()),
    };
    if text.trim().is_empty() {
        return Ok(Some(Map::new()));
    }
    let snippet = format!(
        "\"{OVERRIDE_KEY}\": {}",
        Value::from(CHECK_COMMAND.to_vec())
    );
    let parsed = serde_json::from_str(&text);
    match parsed {
        Ok(Value::Object(map)) => Ok(Some(map)),
        Ok(_) => Err(error(format!("{} is not a JSON object", path.display())).into()),
        Err(e) => Err(error(format!(
            "cannot parse {} as plain JSON ({e}); comments and trailing commas are \
             not supported, edit it by hand:\n  {snippet}",
            path.display()
        ))
        .into()),
    }
}

fn write_settings(path: &Path, settings: &Map<String, Value>) -> Result<()> {
    let mut text = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut text, formatter);
    settings.serialize(&mut serializer)?;
    text.push(b'\n');
    let dir = path
        .parent()
        .ok_or_else(|| error("settings path has no parent"))?;
    fs::create_dir_all(dir)?;
    let tmp = path.with_extension(format!("json.tmp{}", std::process::id()));
    fs::write(&tmp, &text)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vscode_shim_round_trip_keeps_other_settings() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path();
        let path = settings_path(ws);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{\"b\": 1, \"a\": [true]}").unwrap();

        install_vscode_shim(ws, &[]).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let keys: Vec<String> = read_settings(&path)
            .unwrap()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(keys, ["b", "a", OVERRIDE_KEY]);
        assert!(text.contains("\n    \"b\": 1,"), "{text}");
        // Idempotent.
        install_vscode_shim(ws, &[]).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), text);

        uninstall_vscode_shim(ws, &[]).unwrap();
        let keys: Vec<String> = read_settings(&path)
            .unwrap()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(keys, ["b", "a"]);
    }

    #[test]
    fn vscode_shim_creates_and_removes_settings() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path();
        install_vscode_shim(ws, &[]).unwrap();
        let settings = read_settings(&settings_path(ws)).unwrap().unwrap();
        assert_eq!(settings[OVERRIDE_KEY], Value::from(CHECK_COMMAND.to_vec()));
        uninstall_vscode_shim(ws, &[]).unwrap();
        assert!(!ws.join(".vscode").exists());
    }

    #[test]
    fn vscode_shim_leaves_foreign_values_and_jsonc_alone() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path();
        let path = settings_path(ws);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let foreign = format!("{{\"{OVERRIDE_KEY}\": [\"cargo\", \"clippy\"]}}");
        fs::write(&path, &foreign).unwrap();
        uninstall_vscode_shim(ws, &[]).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), foreign);

        let jsonc = "{\n  // comment\n  \"a\": 1,\n}\n";
        fs::write(&path, jsonc).unwrap();
        assert!(install_vscode_shim(ws, &[]).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), jsonc);
    }
}
