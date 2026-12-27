//! Without privilege drop a submission can `#include` any file the caller can read and get its
//! content back in the compiler messages, so codesim must refuse to run unless told otherwise.
//! Runs as a normal user; under root it steps down to `nobody` first.
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("unprivileged-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("subs")).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).unwrap();
    d
}

fn codesim(d: &Path, extra: &[&str]) -> Output {
    command(d, extra).output().unwrap()
}

fn command(d: &Path, extra: &[&str]) -> Command {
    let is_root = fs::metadata("/proc/self").unwrap().uid() == 0;
    let mut c = if is_root {
        let mut c = Command::new("setpriv");
        c.args(["--reuid=65534", "--regid=65534", "--clear-groups", "--", env!("CARGO_BIN_EXE_codesim")]);
        c
    } else {
        Command::new(env!("CARGO_BIN_EXE_codesim"))
    };
    c.arg(d.join("subs"))
        .args(["--static-only", "--no-lint", "--json"])
        .arg(d.join("o.json"))
        .args(extra)
        .env("HOME", d);
    c
}

#[test]
fn refuses_to_run_without_privilege_drop() {
    let d = workdir();
    let secret = d.join("secret.txt");
    fs::write(&secret, "CALLER_ONLY_MARKER x;\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(d.join("subs/a.cpp"), format!("#include \"{}\"\nint main(){{}}\n", secret.display())).unwrap();
    fs::write(d.join("subs/b.cpp"), "int main(){}\n").unwrap();

    let out = codesim(&d, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("--allow-unprivileged"), "{err}");
    assert!(!err.contains("[3/6]"), "nothing may be compiled: {err}");
    assert!(!d.join("o.json").exists());

    let out = codesim(&d, &["--allow-unprivileged"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // a service may run without $HOME: the work directory is then relative to where it starts
    let mut c = command(&d, &["--allow-unprivileged"]);
    let out = c.env_remove("HOME").current_dir(&d).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let json = fs::read_to_string(d.join("o.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["submissions"]["b"]["build_ok"], true, "{}", v["submissions"]["b"]["build_log"]);
    fs::remove_dir_all(&d).unwrap();
}
