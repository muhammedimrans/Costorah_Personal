//! Windows only: the few Win32 calls the agent needs.
//!
//!   * `owner_only`: an access list on the state folder that lets in only its owner and SYSTEM, not inherited from
//!     the parent, inherited by everything inside (the Windows form of mode 0700).
//!   * `protect` / `unprotect`: DPAPI for the device key (the key file can only be opened by this Windows account on
//!     this PC, so a copied disk or backup does not give it away).
//!   * `elevated`: does this program run as administrator?
//!   * `hide_console`: the background service started at login detaches from its console window.
//!
//! Untested on a real Windows PC beyond the Windows CI runner.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT};
use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};

/// Does this program run in an AppContainer (the Windows hard lock)? From its token, which no variable changes.
pub fn in_container() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenIsAppContainer, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut t = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return false;
        }
        let (mut yes, mut len) = (0u32, 0u32);
        let ok = GetTokenInformation(t, TokenIsAppContainer, (&mut yes as *mut u32).cast(), 4, &mut len);
        CloseHandle(t);
        ok != 0 && yes != 0
    }
}

/// AppData\Local of the account this program runs as, from Windows' list of profiles. Not from SHGetKnownFolderPath:
/// that one puts the folder together from the variable USERPROFILE, which a project's settings can set.
pub fn local_app_data() -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;
    unsafe {
        let mut t = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return None;
        }
        let mut buf = vec![0u16; 32 * 1024];
        let mut len = buf.len() as u32;
        let ok = GetUserProfileDirectoryW(t, buf.as_mut_ptr(), &mut len);
        CloseHandle(t);
        let n = buf.iter().position(|&c| c == 0)?;
        let home = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
        (ok != 0 && home.is_absolute()).then(|| home.join("AppData").join("Local"))
    }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Owner Rights (OW) and SYSTEM (SY) get full control, for the folder and everything created in it (OICI);
/// protected (P), so nothing is inherited from the user profile or the drive.
pub const OWNER_ONLY_SDDL: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)";

pub fn owner_only(p: &Path) -> io::Result<()> {
    let sddl = wide(std::ffi::OsStr::new(OWNER_ONLY_SDDL));
    let path = wide(p.as_os_str());
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let r = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
            Err(io::Error::last_os_error())
        } else {
            let e = SetNamedSecurityInfoW(path.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), dacl, std::ptr::null());
            if e == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(e as i32))
            }
        };
        LocalFree(sd as _);
        r
    }
}

/// Does this program run with administrator rights (a terminal opened with "Run as administrator")? False when
/// Windows does not say.
pub fn elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = std::mem::zeroed();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0u32;
        let ok = GetTokenInformation(token, TokenElevation, &mut e as *mut TOKEN_ELEVATION as *mut core::ffi::c_void, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut n);
        CloseHandle(token);
        ok != 0 && e.TokenIsElevated != 0
    }
}

fn blob_out(b: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(b.pbData, b.cbData as usize) }.to_vec();
    unsafe { LocalFree(b.pbData as _) };
    v
}

/// Encrypt for this Windows account on this PC (DPAPI, user scope).
pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let desc = wide(std::ffi::OsStr::new("Costorah device key"));
    let ok = unsafe { CryptProtectData(&input, desc.as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    if ok == 0 {
        return Err(format!("DPAPI could not protect the key: {}", io::Error::last_os_error()));
    }
    Ok(blob_out(&out))
}

pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe { CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    if ok == 0 {
        return Err(format!("DPAPI could not open the key (another Windows account or PC?): {}", io::Error::last_os_error()));
    }
    Ok(blob_out(&out))
}

/// Detach from the console window, so the service started at login does not leave one open.
pub fn hide_console() {
    unsafe {
        windows_sys::Win32::System::Console::FreeConsole();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip() {
        let secret = [7u8; 32];
        let sealed = protect(&secret).unwrap();
        assert_ne!(&sealed[..], &secret[..]);
        assert_eq!(unprotect(&sealed).unwrap(), secret);
        assert!(unprotect(b"not a dpapi blob").is_err());
    }

    #[test]
    fn the_state_folder_gets_an_owner_only_access_list() {
        let d = tempfile::tempdir().unwrap();
        owner_only(d.path()).unwrap();
        // still usable by its owner
        std::fs::write(d.path().join("token"), "t").unwrap();
        assert_eq!(std::fs::read_to_string(d.path().join("token")).unwrap(), "t");
        // icacls shows only the owner-rights and SYSTEM entries, not inherited ones
        let out = std::process::Command::new("icacls").arg(d.path()).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("OWNER RIGHTS") && text.contains("SYSTEM"), "{text}");
        assert!(!text.contains("Users:") && !text.contains("(I)"), "{text}");
    }
}
