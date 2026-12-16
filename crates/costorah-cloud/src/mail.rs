//! Sending the sign-up e-mail, without tying the cloud to one e-mail provider.
//!
//!   COSTORAH_MAIL=stderr                 print the message (development)
//!   COSTORAH_MAIL=command:/usr/sbin/sendmail -t
//!                                        pipe an RFC 5322 message to a local command (sendmail, msmtp, or any
//!                                        provider's SMTP relay configured there)
//!
//! Tests use `Mailer::memory()` to read the code back.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub enum Mailer {
    Stderr,
    Command(Vec<String>),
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
            Ok(Mailer::Command(parts))
        }
        other => Err(format!("COSTORAH_MAIL: unknown mailer {other:?} (use stderr or command:...)")),
    }
}

/// Only plain printable text goes into a header: no CR, LF or other control characters.
fn header_safe(s: &str) -> bool {
    !s.chars().any(|c| c.is_control())
}

impl Mailer {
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

    pub fn send(&self, from: &str, to: &str, subject: &str, body: &str) -> Result<(), String> {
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
            Mailer::Command(cmd) => {
                let msg = format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\nMIME-Version: 1.0\r\n\r\n{}\r\n", body.replace('\n', "\r\n"));
                let mut child = Command::new(&cmd[0]).args(&cmd[1..]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().map_err(|e| format!("mail command: {e}"))?;
                child.stdin.take().unwrap().write_all(msg.as_bytes()).map_err(|e| e.to_string())?;
                let st = child.wait().map_err(|e| e.to_string())?;
                if st.success() {
                    Ok(())
                } else {
                    Err(format!("mail command exited with {st}"))
                }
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
        assert!(matches!(from_env(Some("command:/usr/sbin/sendmail -t")), Ok(Mailer::Command(c)) if c.len() == 2));
        assert!(from_env(Some("command:")).is_err());
        assert!(from_env(Some("ses")).is_err());
        let m = Mailer::memory();
        assert!(m.send("a@b", "x@y\r\nBcc: z@w", "s", "b").is_err());
        m.send("a@b", "x@y", "s", "hello").unwrap();
        assert_eq!(m.last_to("x@y").unwrap(), "hello");
    }
}
