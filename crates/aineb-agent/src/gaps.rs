//! Times in which this laptop's service did not run. The hooks still answer then, with a question or a refusal, but the
//! rules, the notes about a conversation and the record are missing. The service cannot see its own absence, so it leaves
//! a sign of life every minute and looks at the last one when it starts; the hook program notes each step that it
//! had to answer alone.
//!
//! What this cannot see: steps of an agent without hooks, and a stop that was followed by a shutdown of the computer
//! (from the outside that looks like the shutdown itself).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// a restart after an update takes less, also when the last sign of life is a minute old
const SHORT: u64 = 180;
pub const BEAT: u64 = 60;
const KEPT: usize = 50;
/// a hook that answers alone for days must not fill the disk
const MOST: u64 = 512 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Gap {
    pub from: u64,
    pub to: u64,
    /// steps that the hook program answered alone
    pub asked: u64,
    pub refused: u64,
    #[serde(default)]
    pub agents: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Alone {
    t: u64,
    agent: String,
    refused: bool,
}

fn alone_file(dir: &Path) -> PathBuf {
    dir.join("alone.jsonl")
}

/// The hook program answered a step without the service.
pub fn alone(dir: &Path, agent: &str, refused: bool) {
    let p = alone_file(dir);
    if std::fs::metadata(&p).is_ok_and(|m| m.len() > MOST) {
        return;
    }
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    if let (Ok(mut l), Ok(mut f)) = (serde_json::to_string(&Alone { t: crate::service::now(), agent: agent.into(), refused }), o.open(&p)) {
        l.push('\n');
        let _ = std::io::Write::write_all(&mut f, l.as_bytes());
    }
}

pub fn read(dir: &Path) -> Vec<Gap> {
    std::fs::read(dir.join("gaps.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// A sign of life. Returns what is new: at the start the time since the last one, later only steps whose hook did not
/// reach the running service.
pub fn round(dir: &Path, start: bool, now: u64, since: u64) -> Option<Gap> {
    let seen = dir.join("alive");
    let last: Option<u64> = std::fs::read_to_string(&seen).ok().and_then(|t| t.trim().parse().ok());
    // moved first, so that a step noted in this moment goes into a new file
    let taken = dir.join("alone.taken");
    let steps: Vec<Alone> = match std::fs::rename(alone_file(dir), &taken) {
        Ok(()) => {
            let t = std::fs::read_to_string(&taken).unwrap_or_default();
            let _ = std::fs::remove_file(&taken);
            t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
        }
        Err(_) => vec![],
    };
    let _ = crate::state::write_quick(&seen, now.to_string().as_bytes());
    // `since`: before it nobody could work here (the computer was off, or nobody was signed in)
    let off = last.filter(|_| start).map(|l| (l.max(since), now)).filter(|(a, b)| b.saturating_sub(*a) >= SHORT);
    // started late after the computer: worth a line only when an agent was at work
    let off = off.filter(|_| !steps.is_empty() || last.is_some_and(|l| l > since));
    let (from, to) = match (off, steps.first(), steps.last()) {
        (Some((a, b)), Some(s), _) => (a.min(s.t), b),
        (Some(g), None, _) => g,
        (None, Some(a), Some(b)) => (a.t, b.t),
        _ => return None,
    };
    let mut agents: Vec<String> = steps.iter().map(|s| s.agent.clone()).collect();
    agents.sort();
    agents.dedup();
    let refused = steps.iter().filter(|s| s.refused).count() as u64;
    let g = Gap { from, to, asked: steps.len() as u64 - refused, refused, agents };
    let mut all = read(dir);
    all.push(g.clone());
    let skip = all.len().saturating_sub(KEPT);
    let _ = crate::state::write_private(&dir.join("gaps.json"), serde_json::to_string(&all[skip..]).unwrap_or_default().as_bytes());
    Some(g)
}

impl Gap {
    pub fn words(&self) -> String {
        let n = self.asked + self.refused;
        match n {
            0 => "no step of an agent reached the hooks in this time".into(),
            _ => format!("{n} step(s) of {} answered by the hook alone: {} asked, {} refused", self.agents.join(", "), self.asked, self.refused),
        }
    }
}

/// When this computer was started, or this person signed in (Windows with "fast startup" keeps its clock through a
/// shutdown). 0 when it cannot be told.
pub fn since(now: u64) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let _ = now;
        std::fs::read_to_string("/proc/stat").ok().and_then(|t| t.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())).unwrap_or(0)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = now;
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut n = std::mem::size_of::<libc::timeval>();
        let r = unsafe { libc::sysctlbyname(c"kern.boottime".as_ptr(), (&raw mut tv).cast(), &raw mut n, std::ptr::null_mut(), 0) };
        if r == 0 { tv.tv_sec as u64 } else { 0 }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetTickCount64() -> u64;
        }
        #[link(name = "wtsapi32")]
        unsafe extern "system" {
            fn WTSQuerySessionInformationW(server: *mut core::ffi::c_void, session: u32, class: i32, buffer: *mut *mut u8, bytes: *mut u32) -> i32;
            fn WTSFreeMemory(p: *mut core::ffi::c_void);
        }
        let boot = now.saturating_sub(unsafe { GetTickCount64() } / 1000);
        let (mut p, mut n) = (std::ptr::null_mut::<u8>(), 0u32);
        // 24 = WTSSessionInfo; LogonTime is a FILETIME at byte 200 of WTSINFOW
        let signed_in = unsafe {
            if WTSQuerySessionInformationW(std::ptr::null_mut(), u32::MAX, 24, &raw mut p, &raw mut n) != 0 && !p.is_null() {
                let t = if n >= 216 { p.add(200).cast::<i64>().read_unaligned() } else { 0 };
                WTSFreeMemory(p.cast());
                u64::try_from(t / 10_000_000 - 11_644_473_600).unwrap_or(0)
            } else {
                0
            }
        };
        boot.max(if signed_in <= now { signed_in } else { 0 })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = now;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(d: &Path, t: u64, agent: &str, refused: bool) {
        let old = std::fs::read_to_string(alone_file(d)).unwrap_or_default();
        std::fs::write(alone_file(d), old + &serde_json::to_string(&Alone { t, agent: agent.into(), refused }).unwrap() + "\n").unwrap();
    }

    #[test]
    fn a_time_without_the_service_is_found_at_the_next_start() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        assert_eq!(round(d, true, 1000, 10), None, "the first start ever");
        assert_eq!(round(d, false, 1030, 10), None);
        assert_eq!(round(d, true, 1060, 10), None, "a restart after an update");
        // stopped for an hour, with two steps in it
        note(d, 2000, "codex", true);
        note(d, 2100, "claude-code", false);
        let g = round(d, true, 4660, 10).unwrap();
        assert_eq!(g, Gap { from: 1060, to: 4660, asked: 1, refused: 1, agents: vec!["claude-code".into(), "codex".into()] });
        assert!(g.words().contains("2 step(s) of claude-code, codex"));
        assert!(!alone_file(d).exists() && read(d) == [g]);
        // stopped and nothing happened: still said
        assert_eq!(round(d, true, 8000, 10).unwrap().asked, 0);
        // the computer was off over night: nothing to say
        assert_eq!(round(d, true, 50_000, 49_000), None);
        // ... unless an agent worked before the service was up
        note(d, 89_200, "cursor", true);
        let g = round(d, true, 90_000, 89_000).unwrap();
        assert_eq!((g.from, g.to, g.refused), (89_000, 90_000, 1));
        // the service runs, but one hook did not reach it
        note(d, 90_010, "cursor", true);
        let g = round(d, false, 90_030, 89_000).unwrap();
        assert_eq!((g.from, g.to, g.refused), (90_010, 90_010, 1));
        // the clock was set back
        assert_eq!(round(d, true, 500, 10), None);
        assert_eq!(read(d).len(), 4);
    }

    #[test]
    fn this_computer_was_started_in_the_past() {
        let now = crate::service::now();
        let s = since(now);
        assert!(s > now - 400 * 86400 && s <= now, "{s} {now}");
    }
}
