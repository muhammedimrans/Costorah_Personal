//! The Windows hard lock (`aineb-agent run`, Microsoft Execution Containers), on the Windows CI runner. The runner is
//! Windows Server without ProcessContainer, so what is checked is the promise that matters there: aineb-run refuses
//! instead of starting the command unconfined. Where the box can run, the command runs inside it.
#![cfg(windows)]

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_aineb-agent")
}

#[test]
fn unsupported_pcs_are_refused_not_run_unconfined() {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let state = home.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("token"), "tok").unwrap();
    let marker = t.path().join("ran.txt");
    let run = |args: &[&str]| Command::new(bin()).args(args).current_dir(t.path()).env("HOME", &home).env("COSTORAH_HOME", &state).env("COSTORAH_KEYSTORE", "file").output().unwrap();
    let check = run(&["run", "--check"]);
    let check_text = format!("{}{}", String::from_utf8_lossy(&check.stdout), String::from_utf8_lossy(&check.stderr));
    eprintln!("{check_text}");
    let o = run(&["run", "--", "cmd.exe", "/c", "echo ran> ran.txt"]);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    eprintln!("exit {:?}\n{err}", o.status.code());
    if check.status.success() {
        assert_eq!(o.status.code(), Some(0), "{err}");
        assert!(marker.exists(), "it ran, in the project");
    } else {
        assert!(check_text.contains("Windows 11 24H2"), "says what is needed: {check_text}");
        assert_eq!(o.status.code(), Some(2), "{err}");
        assert!(!marker.exists(), "the command must not run outside the box");
    }
    assert!(state.join("box-token").exists(), "the box token is made before the box");
    // a command that does not exist
    assert_eq!(run(&["run", "--", "no-such-command-costorah"]).status.code(), Some(127));
}
