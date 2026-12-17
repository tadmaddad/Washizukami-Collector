//! Network-path detection for input paths.
//!
//! washi never opens an input path that lives on the network: collection
//! targets, glob patterns, dry-run lookups, `%AllNtfsDrives%` drive letters and
//! YARA scan targets are all checked with [`check`] before anything touches
//! them. A blocked path is skipped and recorded as unverified in
//! `collection.log`; it is never opened.
//!
//! Only the output directory (`-o` / `scan --output`) may be a network path,
//! because the operator chooses it deliberately; it is logged as a warning.
//!
//! The string test ([`is_network_path`]) is pure and platform independent so
//! that it can be unit-tested anywhere. Device paths washi generates itself for
//! raw NTFS access (`\\.\C:`, `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`)
//! are not network paths and are never passed through this module.

/// Why an input path was not opened. Written to `collection.log`.
pub const REASON_UNC: &str = "network path (UNC)";
pub const REASON_MAPPED_DRIVE: &str = "drive letter mapped to a network location";

/// NT device names of network redirectors (compared case-insensitively).
const NETWORK_DEVICES: &[&str] = &[
    "MUP",
    "LANMANREDIRECTOR",
    "WEBDAVREDIRECTOR",
    "RDPDR",
    "CSCREDIRECTOR",
];

/// An input path that was not opened because it is on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedPath {
    pub path: String,
    pub reason: &'static str,
}

/// The single entry point used for every input path.
///
/// Returns `Some(reason)` when `path` must not be opened: either the string
/// itself names a network location, or (Windows only) it starts with a drive
/// letter that is mapped to a network location. Neither test performs any
/// network I/O.
pub fn check(path: &str) -> Option<&'static str> {
    if is_network_path(path) {
        return Some(REASON_UNC);
    }
    if let Some(letter) = drive_letter(path)
        && drive_is_network(letter)
    {
        return Some(REASON_MAPPED_DRIVE);
    }
    None
}

/// Pure string test: does `path` name a network location?
///
/// Network: `\\server\share`, `//server/share`, mixed separators
/// (`\/server\share`), `\\?\UNC\...`, `\\.\UNC\...`, `\??\UNC\...`, and NT
/// paths into a network redirector (`\Device\Mup\...`,
/// `\\?\GLOBALROOT\Device\LanmanRedirector\...`, ...).
///
/// Not network: `C:\...`, `\\?\C:\...`, relative paths, `\\.\C:`,
/// `\\.\PhysicalDrive0`, `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\...`.
pub fn is_network_path(path: &str) -> bool {
    let p = path.trim_start().replace('/', "\\");
    let upper = p.to_ascii_uppercase();

    // Win32 device / verbatim namespaces and the NT `\??\` namespace.
    for ns in [r"\\?\", r"\\.\", r"\??\"] {
        if let Some(rest) = upper.strip_prefix(ns) {
            if rest == "UNC" || rest.starts_with(r"UNC\") {
                return true;
            }
            if let Some(after) = rest.strip_prefix("GLOBALROOT") {
                // `\\?\GLOBALROOT` + an NT path, e.g. `\Device\Mup\...`.
                return after.starts_with('\\') && is_network_path(after);
            }
            return false;
        }
    }

    // NT object path, e.g. the target of a mapped drive letter.
    if let Some(rest) = upper.strip_prefix(r"\DEVICE\") {
        let device = rest.split('\\').next().unwrap_or("");
        // `\Device\LanmanRedirector\;Z:0000...` and similar.
        let device = device.split(';').next().unwrap_or("");
        return NETWORK_DEVICES.contains(&device);
    }

    // Plain UNC: two leading separators.
    upper.starts_with(r"\\")
}

/// Drive letter of `C:...` or `\\?\C:...` / `\\.\C:...`, if any.
pub fn drive_letter(path: &str) -> Option<char> {
    let p = path.trim_start().replace('/', "\\");
    let rest = p
        .strip_prefix(r"\\?\")
        .or_else(|| p.strip_prefix(r"\\.\"))
        .unwrap_or(&p);
    let b = rest.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Is drive `letter` mapped to a network location?
///
/// Reads the drive letter's DOS device link with [`dos_device_target`], which
/// is a local object-manager lookup: it never contacts the remote server. A
/// target inside a network redirector (or `\??\UNC\...`) counts as network.
fn drive_is_network(letter: char) -> bool {
    dos_device_target(letter).is_some_and(|target| is_network_path(&target))
}

/// Current target of the DOS device name `X:` (e.g. `\Device\HarddiskVolume3`,
/// `\??\C:\dir` for a `subst` drive, a redirector path for a network drive).
///
/// Uses `QueryDosDeviceW`, a local object-manager lookup that never contacts
/// a remote server. `None` when the letter is not defined (or off Windows).
#[cfg(windows)]
pub fn dos_device_target(letter: char) -> Option<String> {
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows::core::PCWSTR;

    let name: Vec<u16> = format!("{letter}:")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = vec![0u16; 1024];
    let n = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut buf)) } as usize;
    if n == 0 {
        return None;
    }
    // The buffer holds one or more NUL-terminated strings; the first one is
    // the current target.
    let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
    Some(String::from_utf16_lossy(&buf[..end]))
}

#[cfg(not(windows))]
pub fn dos_device_target(_letter: char) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unc_forms_are_network() {
        for p in [
            r"\\server\share\dir\file.exe",
            "//server/share/dir/file.exe",
            r"\\?\UNC\server\share\file.exe",
            "//?/UNC/server/share/file.exe",
            r"\\.\UNC\server\share\file.exe",
            r"\??\UNC\server\share\file.exe",
            r"\/server\share\file.exe",
            r"/\server/share/file.exe",
            r"\\server",
            r"  \\server\share\x",
            r"\\?\unc\server\share",
        ] {
            assert!(is_network_path(p), "{p}");
            assert_eq!(check(p), Some(REASON_UNC), "{p}");
        }
    }

    #[test]
    fn redirector_device_paths_are_network() {
        for p in [
            r"\\?\GLOBALROOT\Device\Mup\server\share\x",
            r"\\?\GLOBALROOT\Device\LanmanRedirector\server\share\x",
            r"\Device\LanmanRedirector\;Z:0000000000012345\server\share",
            r"\Device\Mup\;WebDavRedirector\server\share",
            r"\Device\WebDavRedirector\server\DavWWWRoot",
            r"\Device\RdpDr\;Z:1\tsclient\C",
        ] {
            assert!(is_network_path(p), "{p}");
        }
    }

    #[test]
    fn local_paths_are_not_network() {
        for p in [
            r"C:\Windows\System32\config\SAM",
            "C:/Windows/System32",
            r"c:\users\*\NTUSER.DAT",
            r"relative\path\file.txt",
            "file.txt",
            "/etc/passwd",
            r"\Windows\System32",
            r"\\?\C:\Windows\x.exe",
            r"\\.\C:",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM",
            r"\Device\HarddiskVolume3",
            r"\??\C:\Windows",
            "%SystemRoot%\\System32",
            "",
        ] {
            assert!(!is_network_path(p), "{p}");
        }
    }

    #[test]
    fn drive_letter_parsing() {
        assert_eq!(drive_letter(r"C:\Windows"), Some('C'));
        assert_eq!(drive_letter(r"z:\x"), Some('Z'));
        assert_eq!(drive_letter(r"\\?\D:\x"), Some('D'));
        assert_eq!(drive_letter(r"\\.\E:"), Some('E'));
        assert_eq!(drive_letter(r"\\server\share"), None);
        assert_eq!(drive_letter("relative"), None);
        assert_eq!(drive_letter(""), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn local_paths_pass_check() {
        assert_eq!(check(r"C:\Windows\System32\config\SAM"), None);
        assert_eq!(check(r"\\?\C:\x.exe"), None);
        assert_eq!(check(r"\\.\C:"), None);
    }
}
