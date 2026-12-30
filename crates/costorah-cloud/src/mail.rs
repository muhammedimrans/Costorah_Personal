//! Sending e-mails, without tying the cloud to one e-mail provider.
//!
//!   COSTORAH_MAIL=stderr                 print the message (development)
//!   COSTORAH_MAIL=command:/usr/sbin/sendmail -t
//!                                        pipe an RFC 5322 message to a local command (sendmail, msmtp, or any
//!                                        provider's SMTP relay configured there)
//!
//! The command runs in the background: a request never waits for the mail provider. A message that takes longer than
//! `TIME_LIMIT` is given up, and when `QUEUE` messages wait, new ones are refused.
//!
//! Tests use `Mailer::memory()` to read the code back.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const QUEUE: usize = 200;
/// Messages sent at the same time, so one that hangs does not hold up the others.
const WORKERS: usize = 4;
const TIME_LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub enum Mailer {
    Stderr,
    /// the queue of the background workers
    Command(SyncSender<Vec<u8>>),
    Memory(Arc<Mutex<Vec<(String, String, String)>>>),
}

pub fn from_env(v: Option<&str>) -> Result<Mailer, String> {
    match v.unwrap_or("stderr") {
        "stderr" => Ok(Mailer::Stderr),
        s if s.starts_with("command:") => {
            let parts: Vec<String> = s["command:".len()..].split_whitespace().map(String::from).collect();
            if parts.is_empty() {
                return Err("COSTORAH_MAIL=command: needs a command".into());
            }
            Ok(Mailer::command(parts, QUEUE, TIME_LIMIT))
        }
        other => Err(format!("COSTORAH_MAIL: unknown mailer {other:?} (use stderr or command:...)")),
    }
}

/// Only plain printable text goes into a header: no CR, LF or other control characters.
fn header_safe(s: &str) -> bool {
    !s.chars().any(|c| c.is_control())
}

/// Run the mail command once. Nothing about the message goes into the error, which ends up in the server's log.
fn deliver(cmd: &[String], msg: &[u8], limit: Duration) -> Result<(), String> {
    let end = Instant::now() + limit;
    let mut child = Command::new(&cmd[0]).args(&cmd[1..]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().map_err(|e| format!("mail command: {e}"))?;
    // a message is far smaller than the pipe holds, so this does not wait for the command to read it
    let written = child.stdin.take().unwrap().write_all(msg);
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(st) if st.success() => return written.map_err(|e| e.to_string()),
            Some(st) => return Err(format!("mail command exited with {st}")),
            None if Instant::now() >= end => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("mail command took longer than {} seconds and was stopped", limit.as_secs()));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

impl Mailer {
    fn command(cmd: Vec<String>, queue: usize, limit: Duration) -> Mailer {
        let (tx, rx) = sync_channel::<Vec<u8>>(queue);
        let (rx, cmd) = (Arc::new(Mutex::new(rx)), Arc::new(cmd));
        for _ in 0..WORKERS {
            let (rx, cmd) = (rx.clone(), cmd.clone());
            std::thread::spawn(move || loop {
                let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(msg) = next else { return };
                if let Err(e) = deliver(&cmd, &msg, limit) {
                    eprintln!("costorah-cloud: a mail was not sent: {e}");
                }
            });
        }
        Mailer::Command(tx)
    }

    pub fn memory() -> Mailer {
        Mailer::Memory(Arc::new(Mutex::new(Vec::new())))
    }
    /// The last message sent to `to` (tests).
    pub fn last_to(&self, to: &str) -> Option<String> {
        match self {
            Mailer::Memory(m) => m.lock().unwrap().iter().rev().find(|(t, _, _)| t == to).map(|(_, _, b)| b.clone()),
            _ => None,
        }
    }

    /// Send a message, or with a mail command hand it to the background workers: then an error means only that it was
    /// refused (too many are waiting), and a message that fails later is noted in the server's log.
    pub fn send(&self, from: &str, to: &str, subject: &str, body: &str) -> Result<(), String> {
        self.post(from, to, subject, body, None)
    }

    /// The same for a message whose text has a code in it, which is shown large.
    pub fn send_code(&self, from: &str, to: &str, subject: &str, body: &str, code: &str) -> Result<(), String> {
        self.post(from, to, subject, body, Some(code))
    }

    fn post(&self, from: &str, to: &str, subject: &str, body: &str, code: Option<&str>) -> Result<(), String> {
        if !header_safe(to) || !header_safe(subject) || !header_safe(from) {
            return Err("refusing a header with control characters".into());
        }
        match self {
            Mailer::Stderr => {
                eprintln!("--- mail to {to}: {subject}\n{body}\n---");
                Ok(())
            }
            Mailer::Memory(m) => {
                m.lock().unwrap().push((to.to_string(), subject.to_string(), body.to_string()));
                Ok(())
            }
            Mailer::Command(queue) => {
                let msg = crate::letter::message(from, to, subject, body, code, crate::now());
                queue.try_send(msg).map_err(|e| match e {
                    TrySendError::Full(_) => "too many mails are waiting to be sent".to_string(),
                    TrySendError::Disconnected(_) => "the mail workers have stopped".to_string(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_and_refuses_header_injection() {
        assert!(matches!(from_env(None), Ok(Mailer::Stderr)));
        assert!(matches!(from_env(Some("command:/usr/sbin/sendmail -t")), Ok(Mailer::Command(_))));
        assert!(from_env(Some("command:")).is_err());
        assert!(from_env(Some("ses")).is_err());
        let m = Mailer::memory();
        assert!(m.send("a@b", "x@y\r\nBcc: z@w", "s", "b").is_err());
        m.send("a@b", "x@y", "s", "hello").unwrap();
        assert_eq!(m.last_to("x@y").unwrap(), "hello");
    }

    /// CP-36: a mail command that hangs holds nobody up, is stopped, and does not take unlimited messages.
    #[cfg(unix)]
    #[test]
    fn cp36_a_slow_mail_command_is_not_waited_for() {
        let d = std::env::temp_dir().join(format!("costorah-mail-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let script = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, body).unwrap();
            vec!["/bin/sh".to_string(), p.to_string_lossy().into_owned()]
        };
        let got = d.join("got");
        let wait_for = |what: &dyn Fn() -> bool| (0..500).any(|_| what() || { std::thread::sleep(Duration::from_millis(20)); false });

        let ok = Mailer::command(script("ok", &format!("cat > {}.tmp && mv {}.tmp {}\n", got.display(), got.display(), got.display())), 5, TIME_LIMIT);
        ok.send("a@b", "x@y", "s", "hello").unwrap();
        assert!(wait_for(&|| got.exists()));
        assert!(std::fs::read_to_string(&got).unwrap().contains("To: x@y\r\n"));

        let hangs = Mailer::command(script("hangs", "exec sleep 60\n"), 5, Duration::from_millis(300));
        let t = Instant::now();
        let sent = (0..50).filter(|_| hangs.send("a@b", "x@y", "s", "b").is_ok()).count();
        assert!(t.elapsed() < Duration::from_millis(250), "{:?}", t.elapsed());
        assert!((5..=5 + WORKERS).contains(&sent), "{sent} of 50 taken");
        // the ones that hang are stopped, so there is room again
        assert!(wait_for(&|| hangs.send("a@b", "x@y", "s", "b").is_ok()));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
