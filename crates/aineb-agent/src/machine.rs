//! Which computer this is, so that it can't be connected to a second account by deleting Costorah's folder.
//!
//! The account server gets a hash of the number the system gave this computer, never the number itself. A network
//! (MAC) address would not do: anybody can change it, a laptop has several, and there are so few that a hash of one
//! can be guessed.

use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
fn number() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"].iter().find_map(|p| std::fs::read_to_string(p).ok())
}

#[cfg(target_os = "macos")]
fn number() -> Option<String> {
    let o = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output().ok()?;
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    let line = text.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    line.split('"').nth(3).map(String::from)
}

#[cfg(windows)]
fn number() -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (key, value) = (wide("SOFTWARE\\Microsoft\\Cryptography"), wide("MachineGuid"));
    let mut buf = [0u16; 128];
    let mut size = std::mem::size_of_val(&buf) as u32;
    // SAFETY: both names end with a zero, and `size` is the room in `buf` in bytes
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
    (r == 0).then(|| String::from_utf16_lossy(&buf).trim_end_matches('\0').to_string())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn number() -> Option<String> {
    None
}

/// The hash for `number`. None for one that is missing or a placeholder that many computers share.
fn hash(number: &str) -> Option<String> {
    let n: String = number.trim().to_lowercase().chars().filter(|c| *c != '-').collect();
    if n.len() != 32 || !n.bytes().all(|b| b.is_ascii_hexdigit()) || n.bytes().all(|b| b == n.as_bytes()[0]) {
        return None;
    }
    Some(aineb_core::cloudproto::b64(&Sha256::digest(format!("costorah-machine-v1:{n}"))))
}

pub fn id() -> Option<String> {
    hash(&number()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_computer_is_known_by_a_hash() {
        let (a, b) = ("4C4C4544-0051-3510-8052-B4C04F4A3032", "4c4c45440051351080 52b4c04f4a3032");
        let h = hash(a).unwrap();
        assert_eq!((h.len(), hash(&a.to_lowercase()), hash(&format!("{a}\n"))), (43, Some(h.clone()), Some(h.clone())));
        assert!(!h.to_lowercase().contains("4c4c4544"));
        for no in ["", "uninitialized", b, "00000000-0000-0000-0000-000000000000", "ffffffffffffffffffffffffffffffff"] {
            assert_eq!(hash(no), None, "{no}");
        }
        assert_eq!(id(), id());
    }

    /// Real Windows and Mac computers always have the number.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn this_computer_has_a_number() {
        assert!(id().is_some());
    }
}
