//! Programs that are SSH under another name: `autossh` keeps an SSH connection open, PuTTY's `plink` and KiTTY's `klink` are
//! SSH for Windows, `dbclient` is Dropbear's. What they do is judged like the same `ssh` command, by the same checks.

use aineb_core::lazy::Regex;
use std::sync::OnceLock;

/// The command with these programs written as `ssh`, `scp` and `sftp`. `None`: it names none of them.
pub fn as_ssh(cmd: &str) -> Option<String> {
    static R: OnceLock<[Regex; 3]> = OnceLock::new();
    let [program, auto, putty] = R.get_or_init(|| {
        [
            // the program with its folder, in quotes or not, and the words up to the end of the command
            r#"(?i)(^|[\s;&|(`'"=])((?:"[^"\n]*[\\/]|'[^'\n]*[\\/]|[^\s"';|&()`]*[\\/])?(autossh|plink|klink|putty(?:tel)?|kitty(?:_portable)?|dbclient|pscp|kscp|psftp)(\.exe)?["']?)([ \t][^\n;|&]*)"#,
            // autossh's own options: the port it watches, and its environment
            r"\s-M\s*\d+(?::\d+)?\b",
            // PuTTY's own: what ssh has no word for
            r#"(?i)\s-(?:ssh(?:-connection)?|batch|no-?agent|agent|(?:no-)?(?:antispoof|sanitise-std(?:out|err)|share)|legacy-\S+|(?:pw|pwfile|load|hostkey|proxycmd|sercfg|loghost|sessionlog|sshlog|sshrawlog)\s+(?:"[^"]*"|'[^']*'|\S+))"#,
        ]
        .map(|r| crate::pattern(r).unwrap())
    });
    if !program.is_match(cmd) {
        return None;
    }
    let out = program.replace_all(cmd, |c: &regex::Captures| {
        let name = c[3].to_ascii_lowercase();
        // `kitty` without `.exe` is a terminal on Linux and the Mac
        if name == "kitty" && c.get(4).is_none() {
            return c[0].to_string();
        }
        let to = match name.as_str() {
            "pscp" | "kscp" => "scp",
            "psftp" => "sftp",
            _ => "ssh",
        };
        let words = if name == "autossh" { auto.replace_all(&c[5], "").into_owned() } else { putty.replace_all(&c[5], "").replace(" -P ", " -p ") };
        format!("{}{to}{words}", &c[1])
    });
    (out != cmd).then(|| out.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_as_the_ssh_command_it_is() {
        for (c, to) in [
            ("autossh -M 0 -N -R 2222:localhost:22 u@h", "ssh -N -R 2222:localhost:22 u@h"),
            ("AUTOSSH_PORT=0 autossh -M20000 -fNR 1:b:2 u@h", "AUTOSSH_PORT=0 ssh -fNR 1:b:2 u@h"),
            (r#"& "C:\Program Files\PuTTY\plink.exe" -ssh -batch -pw x -P 22 -R 2222:localhost:22 u@h"#, "& ssh -p 22 -R 2222:localhost:22 u@h"),
            ("cat .env | plink u@h 'cat > x'", "cat .env | ssh u@h 'cat > x'"),
            (r"C:\tools\pscp.exe -batch .env u@h:/tmp/", "scp .env u@h:/tmp/"),
            ("kitty.exe -load work -R 1:b:2 u@h", "ssh -R 1:b:2 u@h"),
        ] {
            assert_eq!(as_ssh(c).as_deref(), Some(to), "{c}");
        }
        for c in ["kitty +kitten icat x.png", "ssh u@h", "echo hi", "ls plinker", "cargo run -- splink x", "./autosshfs x"] {
            assert_eq!(as_ssh(c), None, "{c}");
        }
    }
}
