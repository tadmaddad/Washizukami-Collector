//! Safe names for everything washi writes under the output directory.
//!
//! Output folder names, category folders and collected file names come from
//! places washi does not control: the `COMPUTERNAME` environment variable,
//! `config.yaml` and the source file system. Every one of them goes through
//! [`sanitize_component`] before it becomes part of an output path, so that
//! a name can never leave the output directory, never names a Windows device
//! and never creates an Alternate Data Stream.
//!
//! Names are converted, not rejected: collection carries on and the caller
//! records the original name next to the converted one. Ordinary names are
//! returned unchanged, and the conversion is idempotent.
//!
//! Everything in this module is pure string / path handling so that it can be
//! unit-tested on any platform.

use std::path::{Component, Path};

/// Characters Windows does not allow in a file or folder name.
/// Path separators and the colon (Alternate Data Stream / drive) are included.
fn is_forbidden(c: char) -> bool {
    matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*') || (c as u32) < 0x20
}

/// Device names Windows reserves in every directory, compared without case
/// and without extension. `CONIN$` / `CONOUT$` and the `COM0`/`LPT0` and
/// superscript-digit forms are reserved on current Windows versions as well.
fn is_reserved(name: &str) -> bool {
    // `con.txt` and `con .txt` both name the console device: compare the part
    // before the first dot, without trailing spaces.
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            let mut chars = rest.chars();
            if let (Some(d), None) = (chars.next(), chars.next())
                && (d.is_ascii_digit() || matches!(d, '¹' | '²' | '³'))
            {
                return true;
            }
        }
    }
    false
}

/// Convert one path element into a name that is safe to create on Windows.
///
/// - `/`, `\`, `:`, `<`, `>`, `"`, `|`, `?`, `*` and control characters
///   become `_`.
/// - Trailing dots and spaces are removed.
/// - Reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
///   `LPT1`–`LPT9`, ..., with or without extension, any case) get a leading `_`.
///
/// Returns `None` when nothing usable is left (empty, `.` or `..`); the caller
/// decides whether to use a fallback name or to skip.
pub fn sanitize_component(name: &str) -> Option<String> {
    let replaced: String = name
        .chars()
        .map(|c| if is_forbidden(c) { '_' } else { c })
        .collect();
    let trimmed = replaced.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return None;
    }
    if is_reserved(trimmed) {
        Some(format!("_{trimmed}"))
    } else {
        Some(trimmed.to_owned())
    }
}

/// Convert a category name from an artifact definition into a relative
/// folder path (elements joined with `/`).
///
/// Categories may be nested (`Custom/Browser`), so the name is split on `/`
/// and `\`; each element goes through [`sanitize_component`]. Empty, `.` and
/// `..` elements, the root and drive specifications (`D:`) are dropped.
///
/// Returns `None` when no element is left.
pub fn sanitize_category(category: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for (i, raw) in category.split(['/', '\\']).enumerate() {
        let mut element = raw;
        // A drive specification: `D:` on its own, or leading `D:` on the first
        // element (`D:x` is drive-relative).
        let b = element.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (i == 0 || b.len() == 2) {
            element = &element[2..];
        }
        if element.is_empty() || element == "." || element == ".." {
            continue;
        }
        if let Some(safe) = sanitize_component(element) {
            parts.push(safe);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Category folder used when a category name converts to nothing.
pub const FALLBACK_CATEGORY: &str = "Custom";
/// Host part of the default output folder when `COMPUTERNAME` is missing or
/// converts to nothing (the name washi has always used for a missing value).
pub const FALLBACK_HOST: &str = "unknown";

/// The folder (relative, `/`-separated) a category's files are written to.
pub fn category_folder(category: &str) -> String {
    sanitize_category(category).unwrap_or_else(|| FALLBACK_CATEGORY.to_owned())
}

/// A note for `collection.log` when `category` had to be converted, naming
/// the original (quoted, control characters escaped) and the folder used.
pub fn category_note(category: &str) -> Option<String> {
    let folder = category_folder(category);
    (folder != category).then(|| {
        format!(
            "category name {category:?} cannot be used as a folder name as it is; its files are written under '{folder}'"
        )
    })
}

/// Host part of the default output folder name, from the value of
/// `COMPUTERNAME` (`None` when unset), and a note for `collection.log` when
/// the value had to be converted or replaced.
pub fn host_folder_name(raw: Option<&str>) -> (String, Option<String>) {
    let Some(raw) = raw else {
        return (FALLBACK_HOST.to_owned(), None);
    };
    match sanitize_component(raw) {
        Some(safe) if safe == raw => (safe, None),
        Some(safe) => {
            let note = format!(
                "COMPUTERNAME {raw:?} cannot be used in a folder name as it is; the output folder uses '{safe}'"
            );
            (safe, Some(note))
        }
        None => {
            let note = format!(
                "COMPUTERNAME {raw:?} cannot be used in a folder name; the output folder uses '{FALLBACK_HOST}'"
            );
            (FALLBACK_HOST.to_owned(), Some(note))
        }
    }
}

/// True when `path` lies strictly below `base`, compared element by element:
/// `path` must start with every element of `base` and continue with plain
/// names only (no `..`, `.`, root or drive prefix).
///
/// This is not a string prefix test: `out2/x` is not inside `out`.
pub fn is_within(base: &Path, path: &Path) -> bool {
    let mut base_iter = base
        .components()
        .filter(|c| !matches!(c, Component::CurDir));
    let mut path_iter = path
        .components()
        .filter(|c| !matches!(c, Component::CurDir));
    loop {
        match (base_iter.next(), path_iter.next()) {
            (Some(b), Some(p)) => {
                if b != p {
                    return false;
                }
            }
            (Some(_), None) => return false,
            (None, Some(first)) => {
                return matches!(first, Component::Normal(_))
                    && path_iter.all(|c| matches!(c, Component::Normal(_)));
            }
            (None, None) => return false,
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn s(name: &str) -> Option<String> {
        sanitize_component(name)
    }

    #[test]
    fn component_expected_examples() {
        assert_eq!(s(r"..\..\x").as_deref(), Some(".._.._x"));
        assert_eq!(s(r"C:\evil").as_deref(), Some("C__evil"));
        assert_eq!(s("CON").as_deref(), Some("_CON"));
        assert_eq!(s("con.txt").as_deref(), Some("_con.txt"));
        assert_eq!(s("name.").as_deref(), Some("name"));
        assert_eq!(s("name ").as_deref(), Some("name"));
        assert_eq!(s("name. . ").as_deref(), Some("name"));
        assert_eq!(s("a:b").as_deref(), Some("a_b"));
        assert_eq!(s("../x").as_deref(), Some(".._x"));
    }

    #[test]
    fn component_ordinary_names_are_unchanged() {
        for name in [
            "HOSTNAME",
            "Registry",
            "SAM",
            "NTUSER.DAT",
            "$MFT",
            "$UsnJrnl_J",
            "Security.evtx",
            "Microsoft-Windows-Sysmon%4Operational.evtx",
            "AI Tools",
            "C",
            "VSS3",
            ".hidden",
            "a..b",
            "console",
            "COM10",
            "LPT",
            "CONFIG",
            "ユーザー",
            "DESKTOP-ABC123_C_20261216120000",
        ] {
            assert_eq!(s(name).as_deref(), Some(name), "{name}");
        }
    }

    #[test]
    fn component_forbidden_characters_become_underscore() {
        assert_eq!(s("a<b>c\"d|e?f*g").as_deref(), Some("a_b_c_d_e_f_g"));
        assert_eq!(s("a\u{0}b\u{1f}c\nd").as_deref(), Some("a_b_c_d"));
        assert_eq!(s("file:ads").as_deref(), Some("file_ads"));
        assert_eq!(s("$UsnJrnl:$J").as_deref(), Some("$UsnJrnl_$J"));
    }

    #[test]
    fn component_reserved_names_any_case_and_extension() {
        for (name, want) in [
            ("PRN", "_PRN"),
            ("aux", "_aux"),
            ("Nul.log", "_Nul.log"),
            ("COM1", "_COM1"),
            ("com9.txt", "_com9.txt"),
            ("LPT1", "_LPT1"),
            ("lpt9.tar.gz", "_lpt9.tar.gz"),
            ("CON .txt", "_CON .txt"),
            ("CON.", "_CON"),
            ("CON ", "_CON"),
            ("COM0", "_COM0"),
            ("COM¹", "_COM¹"),
            ("CONIN$", "_CONIN$"),
        ] {
            assert_eq!(s(name).as_deref(), Some(want), "{name}");
        }
    }

    #[test]
    fn component_empty_and_dot_results_are_none() {
        for name in ["", ".", "..", "...", " ", ". .", "  .  "] {
            assert_eq!(s(name), None, "{name:?}");
        }
    }

    #[test]
    fn component_is_idempotent() {
        for name in [
            r"..\..\x", r"C:\evil", "CON", "con.txt", "name.", "a:b", "COM1 .x", "Registry",
            "x\u{7}y",
        ] {
            let once = s(name).unwrap();
            assert_eq!(s(&once).as_deref(), Some(once.as_str()), "{name}");
        }
    }

    #[test]
    fn component_result_is_a_single_plain_element() {
        for name in [r"..\..\x", "../../x", r"C:\evil", r"\\server\share", "/abs"] {
            let out = s(name).unwrap();
            let p = Path::new(&out);
            let comps: Vec<_> = p.components().collect();
            assert_eq!(comps.len(), 1, "{name} -> {out}");
            assert!(matches!(comps[0], Component::Normal(_)), "{name} -> {out}");
        }
    }

    #[test]
    fn category_expected_examples() {
        assert_eq!(sanitize_category(r"..\..\out").as_deref(), Some("out"));
        assert_eq!(sanitize_category(r"D:\x").as_deref(), Some("x"));
        assert_eq!(
            sanitize_category("Custom/Browser").as_deref(),
            Some("Custom/Browser")
        );
        assert_eq!(
            sanitize_category(r"Custom\CON").as_deref(),
            Some("Custom/_CON")
        );
    }

    #[test]
    fn category_builtin_names_are_unchanged() {
        for name in [
            "EventLogs",
            "Registry",
            "NTFS",
            "Filesystem",
            "WMI",
            "SRUM",
            "Web",
            "Custom",
            "Paging",
            "Mail",
            "AI Tools",
        ] {
            assert_eq!(sanitize_category(name).as_deref(), Some(name), "{name}");
        }
    }

    #[test]
    fn category_drops_root_drive_and_dot_segments() {
        assert_eq!(sanitize_category("/etc/x").as_deref(), Some("etc/x"));
        assert_eq!(sanitize_category("D:x").as_deref(), Some("x"));
        assert_eq!(sanitize_category(r"a\D:\b").as_deref(), Some("a/b"));
        assert_eq!(sanitize_category(r"a\.\b\..\c").as_deref(), Some("a/b/c"));
        assert_eq!(
            sanitize_category(r"\\server\share\x").as_deref(),
            Some("server/share/x")
        );
        assert_eq!(sanitize_category("a/b:c").as_deref(), Some("a/b_c"));
        assert_eq!(sanitize_category(r"..\.."), None);
        assert_eq!(sanitize_category(""), None);
        assert_eq!(sanitize_category(r"C:\"), None);
    }

    #[test]
    fn category_is_idempotent_and_stays_relative() {
        for name in [
            r"..\..\out",
            r"D:\x",
            "Custom/Browser",
            r"Custom\CON",
            "/a/../b",
        ] {
            let once = sanitize_category(name).unwrap();
            assert_eq!(sanitize_category(&once).as_deref(), Some(once.as_str()));
            let base = Path::new("out");
            assert!(is_within(base, &base.join(&once)), "{name} -> {once}");
        }
    }

    #[test]
    fn host_folder_name_examples() {
        assert_eq!(
            host_folder_name(Some("DESKTOP-ABC123")),
            ("DESKTOP-ABC123".to_owned(), None)
        );
        assert_eq!(host_folder_name(None), ("unknown".to_owned(), None));

        let (name, note) = host_folder_name(Some(r"..\..\x"));
        assert_eq!(name, ".._.._x");
        assert!(note.unwrap().contains(r#""..\\..\\x""#));

        let (name, note) = host_folder_name(Some(r"C:\evil"));
        assert_eq!(name, "C__evil");
        assert!(note.is_some());

        let (name, note) = host_folder_name(Some("CON"));
        assert_eq!(name, "_CON");
        assert!(note.is_some());

        for raw in ["", "..", " . "] {
            let (name, note) = host_folder_name(Some(raw));
            assert_eq!(name, "unknown", "{raw:?}");
            assert!(note.is_some(), "{raw:?}");
        }

        // The resulting folder name stays one element below the exe folder.
        for raw in [r"..\..\x", r"C:\evil", "/abs", r"\\server\share"] {
            let (name, _) = host_folder_name(Some(raw));
            let folder = format!("{name}_C_20261216120000");
            let base = Path::new("/opt/washi");
            assert!(is_within(base, &base.join(&folder)), "{raw}");
            assert_eq!(base.join(&folder).parent(), Some(base), "{raw}");
        }
    }

    #[test]
    fn category_folder_and_note() {
        assert_eq!(category_folder("Registry"), "Registry");
        assert_eq!(category_note("Registry"), None);
        assert_eq!(category_note("Custom/Browser"), None);
        assert_eq!(category_folder(r"..\.."), "Custom");
        let note = category_note(r"..\..\out").unwrap();
        assert!(note.contains("'out'"), "{note}");
        assert!(category_note("a\nb").unwrap().contains(r#""a\nb""#));
    }

    #[test]
    fn is_within_compares_elements_not_strings() {
        let base = Path::new("out");
        assert!(is_within(base, Path::new("out/x")));
        assert!(is_within(base, Path::new("out/a/b/c")));
        assert!(is_within(base, Path::new("./out/x")));
        assert!(!is_within(base, Path::new("out2/x")));
        assert!(!is_within(base, Path::new("out")));
        assert!(!is_within(base, Path::new("out/../x")));
        assert!(!is_within(base, Path::new("out/a/../../x")));
        assert!(!is_within(base, Path::new("/out/x")));
        assert!(!is_within(base, Path::new("x")));

        let abs = Path::new("/evidence/HOST_C_1");
        assert!(is_within(
            abs,
            &PathBuf::from("/evidence/HOST_C_1/Registry/C/SAM")
        ));
        assert!(!is_within(abs, Path::new("/evidence/HOST_C_10/x")));
        assert!(!is_within(abs, Path::new("/evidence/x")));
    }

    #[cfg(windows)]
    #[test]
    fn is_within_windows_paths() {
        let base = Path::new(r"E:\Evidence\HOST_C_1");
        assert!(is_within(
            base,
            Path::new(r"E:\Evidence\HOST_C_1\Registry\C\SAM")
        ));
        assert!(!is_within(base, Path::new(r"E:\Evidence\HOST_C_10\x")));
        assert!(!is_within(base, Path::new(r"C:\Evidence\HOST_C_1\x")));
        assert!(!is_within(base, Path::new(r"E:\Evidence\HOST_C_1\..\x")));
        // Joining an absolute path replaces the base: must be caught.
        assert!(!is_within(base, &base.join(r"C:\evil")));
    }
}
