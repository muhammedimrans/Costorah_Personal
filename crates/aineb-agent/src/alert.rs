//! An alert on this computer when a question waits: a message of the system's own, so it also shows while the
//! dashboard is behind other windows. It tells and does not answer: that takes the dashboard, the phone or the agent.
//!
//! What it shows comes from an agent's call, so it is never put into a script or a command line that is read again: the
//! system's program gets it as an argument (macOS, Linux) or in its environment (Windows).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// At most one alert in this time; a burst of questions is one message.
const EVERY_SECS: u64 = 4;
static LAST: AtomicU64 = AtomicU64::new(0);

/// Windows: the message as the system wants it, under Costorah's own name. The texts are in the environment.
const TOAST: &str = r#"$ErrorActionPreference='Stop'
$k='HKCU:\Software\Classes\AppUserModelId\Costorah.Personal'
if(-not(Test-Path $k)){New-Item $k -Force|Out-Null}
Set-ItemProperty $k DisplayName 'Costorah'
[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom,ContentType=WindowsRuntime]
$e={param($s)[Security.SecurityElement]::Escape($s)}
$x=New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml('<toast><visual><binding template="ToastGeneric"><text>'+(&$e $env:COSTORAH_ALERT_TITLE)+'</text><text>'+(&$e $env:COSTORAH_ALERT_TEXT)+'</text></binding></visual></toast>')
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Costorah.Personal').Show((New-Object Windows.UI.Notifications.ToastNotification $x))"#;

/// The text as one short piece without characters that change how it is shown.
fn plain(s: &str, max: usize) -> String {
    let hidden = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let s: String = s.chars().map(|c| if hidden(c) { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= max {
        return s;
    }
    s.chars().take(max - 1).collect::<String>() + "…"
}

/// The program that shows a message on this system.
fn program() -> Result<PathBuf, String> {
    let there = |l: &[&str]| l.iter().map(PathBuf::from).find(|p| p.is_file());
    if cfg!(target_os = "macos") {
        return there(&["/usr/bin/osascript"]).ok_or("osascript is missing".into());
    }
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let p = PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        return if p.is_file() { Ok(p) } else { Err("Windows PowerShell is missing".into()) };
    }
    there(&["/usr/bin/notify-send", "/bin/notify-send", "/usr/local/bin/notify-send"]).ok_or("the program notify-send is not installed (package libnotify-bin or libnotify)".into())
}

/// The call that shows `title` and `text`.
fn command(program: PathBuf, title: &str, text: &str) -> Command {
    let (title, text) = (plain(title, 80), plain(text, 240));
    let mut c = Command::new(program);
    if cfg!(target_os = "macos") {
        c.args(["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run", "--", &title, &text]);
    } else if cfg!(windows) {
        c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", TOAST]).env("COSTORAH_ALERT_TITLE", title).env("COSTORAH_ALERT_TEXT", text);
    } else {
        // the text part is read as simple markup
        let text = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        c.args(["--app-name=Costorah", "--urgency=normal", "--", &title, &text]);
    }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // no console window
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    c
}

/// Show it now and say whether that worked.
pub fn show(title: &str, text: &str) -> Result<(), String> {
    let mut c = command(program()?, title, text).spawn().map_err(|e| format!("the alert could not be shown: {e}"))?;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        match c.try_wait().map_err(|e| e.to_string())? {
            Some(s) if s.success() => return Ok(()),
            Some(_) => {
                let mut why = String::new();
                if let Some(e) = c.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(e, 2000), &mut why);
                }
                return Err(format!("this computer did not take the alert: {}", plain(&why, 200)));
            }
            None if std::time::Instant::now() > end => {
                let _ = c.kill();
                let _ = c.wait();
                return Err("this computer did not answer".into());
            }
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

/// Show it in the background, unless one was shown just now.
pub fn notify(title: String, text: String) {
    let now = crate::service::now();
    if now.saturating_sub(LAST.swap(now, SeqCst)) < EVERY_SECS || cfg!(test) {
        return;
    }
    std::thread::spawn(move || {
        if let Err(e) = show(&title, &text) {
            eprintln!("costorah: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_an_agent_wrote_stays_text() {
        let nasty = "rm -rf \"$(id)\"; <b>x</b> & `y` '+$z\n\u{202e}end\u{0007}";
        let c = command("prog".into(), "Costorah", nasty);
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        if cfg!(windows) {
            assert!(!args.iter().any(|a| a.contains("$(id)")), "not in the script");
            let env: Vec<_> = c.get_envs().filter_map(|(k, v)| Some((k.to_str()?, v?.to_str()?))).collect();
            assert!(env.iter().any(|(k, v)| *k == "COSTORAH_ALERT_TEXT" && *v == "rm -rf \"$(id)\"; <b>x</b> & `y` '+$z end"), "{env:?}");
            return;
        }
        // one argument, the last, after `--`
        assert_eq!(args.iter().filter(|a| a.contains("$(id)")).count(), 1);
        assert_eq!(args[args.len() - 3..args.len() - 1], ["--", "Costorah"]);
        let want = if cfg!(target_os = "macos") { "rm -rf \"$(id)\"; <b>x</b> & `y` '+$z end" } else { "rm -rf \"$(id)\"; &lt;b&gt;x&lt;/b&gt; &amp; `y` '+$z end" };
        assert_eq!(args.last().unwrap(), want);
    }

    #[test]
    fn long_texts_are_cut() {
        assert_eq!(plain("a  b\r\n c", 10), "a b c");
        assert_eq!(plain(&"é".repeat(300), 240).chars().count(), 240);
    }

    /// Linux: the real call, to a stand-in for notify-send.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_program_gets_the_words() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("notify-send");
        std::fs::write(&p, format!("#!/bin/sh\nprintf '%s|' \"$@\" > {}/got\n", d.path().display())).unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert!(command(p, "Costorah", "Codex: git push").status().unwrap().success());
        assert_eq!(std::fs::read_to_string(d.path().join("got")).unwrap(), "--app-name=Costorah|--urgency=normal|--|Costorah|Codex: git push|");
    }
}
