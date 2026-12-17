//! Same-volume output guard.
//!
//! Writing evidence onto a volume that is being collected changes that volume
//! (free clusters, `$MFT`, `$UsnJrnl`, ...) and can put washi's own output
//! into the collection. Before anything is written, washi compares the volume
//! of the output directory with the volumes it is about to read and stops when
//! they are the same, unless `--allow-same-volume-output` is given.
//!
//! The decision is made by pure string functions ([`volume_of`],
//! [`resolve_output_volume`], [`check_output_volume`], [`decide`]) so that it
//! can be unit-tested anywhere. Only [`fs_probe`] touches the file system, and
//! only to read link metadata of local path elements; it never follows a link
//! and never contacts a network location.
//!
//! Volumes are identified by drive letter (case-insensitive). Network output
//! (UNC or a network-mapped drive, see [`crate::netpath`]) is never the same
//! volume as a local target: it is allowed with the existing warning.

use std::collections::BTreeSet;

use crate::netpath;

/// The volume a path lives on, as far as the path string tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeId {
    /// A local drive letter (upper case).
    Drive(char),
    /// A network location; holds the reason from [`crate::netpath`].
    Network(&'static str),
    /// Any other form (e.g. `\\?\Volume{GUID}\`): not identified.
    Unknown(String),
}

/// Volume of `path` from its string alone (no file system access).
///
/// `C:\x`, `c:x`, `\\?\C:\x`, `\\.\C:` and `\??\C:\x` are drive `C`.
/// UNC and redirector paths are network.
pub fn volume_of(path: &str) -> VolumeId {
    if netpath::is_network_path(path) {
        return VolumeId::Network(netpath::REASON_UNC);
    }
    let p = path.trim_start().replace('/', "\\");
    let rest = p.strip_prefix(r"\??\").unwrap_or(&p);
    match netpath::drive_letter(rest) {
        Some(d) => VolumeId::Drive(d),
        None => VolumeId::Unknown(path.to_owned()),
    }
}

/// What a link probe found at one existing path element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// The element does not exist (the rest of the path does not either).
    Missing,
    /// An ordinary directory or file.
    Plain,
    /// A symbolic link, junction, mount point or `subst` drive, with its
    /// target as read from the link itself.
    Link(String),
    /// A reparse point whose target cannot be read, or an element that could
    /// not be examined.
    Opaque(String),
}

/// Maximum number of links followed while resolving the output path.
const MAX_LINK_HOPS: usize = 32;

/// Volume that the output path really lands on.
///
/// `path` must be absolute. Walks the path element by element from the drive
/// root and asks `probe` about each one that exists; a link is replaced by its
/// target and the walk starts again. The walk stops at the first missing
/// element: an output folder that does not exist yet is judged by its nearest
/// existing parent. The drive root itself is probed too (`subst` drives).
///
/// `probe` is never called on a network path or on anything below a link.
pub fn resolve_output_volume(path: &str, probe: &mut dyn FnMut(&str) -> Probe) -> VolumeId {
    let mut current = path.replace('/', "\\");
    for _ in 0..MAX_LINK_HOPS {
        let vol = volume_of(&current);
        let VolumeId::Drive(drive) = vol else {
            return vol;
        };
        // Elements after the drive prefix, `.` and `..` folded lexically.
        let rest = strip_drive_prefix(&current);
        let mut elements: Vec<&str> = Vec::new();
        for e in rest.split('\\') {
            match e {
                "" | "." => {}
                ".." => {
                    elements.pop();
                }
                e => elements.push(e),
            }
        }

        let mut next: Option<String> = None;
        // Index 0 is the drive root itself.
        for depth in 0..=elements.len() {
            let probed = if depth == 0 {
                format!("{drive}:\\")
            } else {
                format!("{drive}:\\{}", elements[..depth].join("\\"))
            };
            match probe(&probed) {
                Probe::Missing => return VolumeId::Drive(drive),
                Probe::Plain => {}
                Probe::Opaque(why) => return VolumeId::Unknown(why),
                Probe::Link(target) => {
                    let target = target.replace('/', "\\");
                    let remaining = elements[depth..].join("\\");
                    let base = if netpath::is_network_path(&target)
                        || !matches!(volume_of(&target), VolumeId::Unknown(_))
                    {
                        target
                    } else if !target.starts_with('\\') && depth > 0 {
                        // Relative link target: relative to the link's folder.
                        format!("{drive}:\\{}\\{target}", elements[..depth - 1].join("\\"))
                    } else {
                        return VolumeId::Unknown(target);
                    };
                    next = Some(if remaining.is_empty() {
                        base
                    } else {
                        format!("{}\\{remaining}", base.trim_end_matches('\\'))
                    });
                    break;
                }
            }
        }
        match next {
            Some(n) => current = n,
            None => return VolumeId::Drive(drive),
        }
    }
    VolumeId::Unknown(format!("too many links in '{path}'"))
}

/// The path after its `X:` prefix (`\\?\`, `\\.\` and `\??\` forms included).
fn strip_drive_prefix(path: &str) -> &str {
    let rest = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\\.\"))
        .or_else(|| path.strip_prefix(r"\??\"))
        .unwrap_or(path);
    rest.get(2..).unwrap_or("")
}

/// Result of comparing the output volume with the collection targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputVolume {
    /// Output on a network location: allowed, warned about elsewhere.
    Network,
    /// Output on a local volume none of the targets use.
    Distinct(char),
    /// Output on the same local volume as at least one target.
    Same(char),
    /// The output volume could not be identified (holds a description).
    Unknown(String),
}

/// Compare the output volume with the volumes the run reads.
pub fn check_output_volume(output: &VolumeId, targets: &BTreeSet<char>) -> OutputVolume {
    match output {
        VolumeId::Network(_) => OutputVolume::Network,
        VolumeId::Drive(d) => {
            let d = d.to_ascii_uppercase();
            if targets.iter().any(|t| t.eq_ignore_ascii_case(&d)) {
                OutputVolume::Same(d)
            } else {
                OutputVolume::Distinct(d)
            }
        }
        VolumeId::Unknown(s) => OutputVolume::Unknown(s.clone()),
    }
}

/// What to do about the output volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Go on; nothing to report.
    Proceed,
    /// Go on, but show and record this warning.
    Warn(String),
    /// Stop before anything is written; the message says why and what to do.
    Refuse(String),
}

/// Error returned when a run stops because of the output volume. Carries the
/// message from [`Action::Refuse`]; nothing has been written at that point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// The flag that allows same-volume output.
pub const ALLOW_FLAG: &str = "--allow-same-volume-output";

/// Decide what to do.
///
/// `writes` is false for runs that write nothing (dry run): they never stop,
/// they only warn. `allow` is `--allow-same-volume-output`.
/// An output volume that cannot be identified is treated like the same volume:
/// washi cannot show that it is safe.
pub fn decide(check: &OutputVolume, targets: &BTreeSet<char>, allow: bool, writes: bool) -> Action {
    let target_list = targets
        .iter()
        .map(|d| format!("{d}:"))
        .collect::<Vec<_>>()
        .join(", ");
    let problem = match check {
        OutputVolume::Network | OutputVolume::Distinct(_) => return Action::Proceed,
        OutputVolume::Same(d) => format!(
            "output directory is on volume {d}:, which is also being collected ({target_list})"
        ),
        OutputVolume::Unknown(what) => format!(
            "cannot tell which volume the output directory is on ({what}); it may be a volume being collected ({target_list})"
        ),
    };
    if !writes {
        Action::Warn(format!(
            "{problem} — a real run would stop here unless {ALLOW_FLAG} is given"
        ))
    } else if allow {
        Action::Warn(format!(
            "{problem} — writing anyway because {ALLOW_FLAG} was given"
        ))
    } else {
        Action::Refuse(format!(
            "{problem}. Writing there can change the evidence. Nothing has been written. \
             Choose an output directory on another volume (for example an external disk) with -o, \
             or add {ALLOW_FLAG} if this is intended."
        ))
    }
}

/// The stricter of two actions (Refuse over Warn over Proceed; the first one
/// wins a tie).
pub fn stricter(a: Action, b: Action) -> Action {
    fn rank(a: &Action) -> u8 {
        match a {
            Action::Proceed => 0,
            Action::Warn(_) => 1,
            Action::Refuse(_) => 2,
        }
    }
    if rank(&b) > rank(&a) { b } else { a }
}

/// Split the drives found by `%AllNtfsDrives%` into those kept for collection
/// and those excluded because the output directory is on them.
///
/// Only automatically expanded drives are ever excluded: a volume named
/// explicitly (`--volume`, a concrete `target_path`) stays a target, so an
/// output on it is still refused by [`decide`]. Nothing is excluded when the
/// output is on the network or on an unidentified volume (that case is
/// refused by [`decide`]), or when `allow` (`--allow-same-volume-output`) asks
/// to collect the output volume as well.
///
/// Returns `(kept, excluded)`, both in the order of `auto`.
pub fn exclude_output_volume(
    auto: &[char],
    output: &VolumeId,
    allow: bool,
) -> (Vec<char>, Vec<char>) {
    let out = match output {
        VolumeId::Drive(d) if !allow => *d,
        _ => return (auto.to_vec(), Vec::new()),
    };
    auto.iter()
        .copied()
        .partition(|d| !d.eq_ignore_ascii_case(&out))
}

/// The note recorded once per run for the excluded drives.
pub fn exclusion_note(excluded: &[char], dry_run: bool) -> Option<String> {
    if excluded.is_empty() {
        return None;
    }
    let list = excluded
        .iter()
        .map(|d| format!("{d}:"))
        .collect::<Vec<_>>()
        .join(", ");
    let verb = if dry_run {
        "would be excluded"
    } else {
        "excluded"
    };
    Some(format!(
        "Output volume {list} {verb} from %AllNtfsDrives% collection targets"
    ))
}

/// Volumes named by a list of input path strings (network and unidentified
/// paths are left out: network inputs are never opened).
pub fn target_volumes<'a>(paths: impl IntoIterator<Item = &'a str>) -> BTreeSet<char> {
    paths
        .into_iter()
        .filter_map(|p| match volume_of(p) {
            VolumeId::Drive(d) => Some(d),
            _ => None,
        })
        .collect()
}

// ── File system side ──────────────────────────────────────────────────────────

/// Decide about `output` for a run that reads `targets`.
///
/// `output` is made absolute without touching the file system. A network
/// output (by string or by a network-mapped drive letter, see
/// [`crate::netpath::check`]) is never examined further. Otherwise the path is
/// resolved through links with [`fs_probe`] up to its nearest existing parent.
pub fn guard_output(
    output: &std::path::Path,
    targets: &BTreeSet<char>,
    allow: bool,
    writes: bool,
) -> Action {
    let vol = output_volume(output);
    decide(&check_output_volume(&vol, targets), targets, allow, writes)
}

/// Volume the output directory really lands on (see [`guard_output`]).
pub fn output_volume(output: &std::path::Path) -> VolumeId {
    let absolute = std::path::absolute(output).unwrap_or_else(|_| output.to_owned());
    let text = absolute.to_string_lossy();
    match netpath::check(&text) {
        Some(reason) => VolumeId::Network(reason),
        None => resolve_output_volume(&text, &mut fs_probe),
    }
}

/// True when `md` (from `symlink_metadata`) is a symbolic link or any other
/// reparse point (junction, mount point, ...).
pub fn is_reparse_point(md: &std::fs::Metadata) -> bool {
    if md.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Probe one local path element for [`resolve_output_volume`].
///
/// Reads the element's own metadata and, for a link, the link itself; never
/// opens what the link points to. A drive root is checked through its DOS
/// device name first (a local lookup): a network-mapped drive is reported as
/// a link to its network target, so nothing on it is ever probed, and a
/// `subst` drive as a link to the folder it stands for.
pub fn fs_probe(path: &str) -> Probe {
    if let Some(letter) = drive_root_letter(path)
        && let Some(target) = netpath::dos_device_target(letter)
    {
        if netpath::is_network_path(&target) {
            return Probe::Link(target);
        }
        // `subst X: C:\dir` shows up as `\??\C:\dir`.
        if let Some(rest) = target.strip_prefix(r"\??\") {
            return Probe::Link(rest.to_owned());
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if is_reparse_point(&md) {
                match std::fs::read_link(path) {
                    Ok(t) => Probe::Link(t.to_string_lossy().into_owned()),
                    Err(e) => Probe::Opaque(format!(
                        "'{path}' is a reparse point whose target cannot be read: {e}"
                    )),
                }
            } else {
                Probe::Plain
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Probe::Missing,
        Err(e) => Probe::Opaque(format!("cannot examine '{path}': {e}")),
    }
}

/// `C` for `C:\` exactly.
fn drive_root_letter(path: &str) -> Option<char> {
    let b = path.as_bytes();
    if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn set(drives: &[char]) -> BTreeSet<char> {
        drives.iter().copied().collect()
    }

    /// Resolve with a probe that knows only `links` and `existing` paths
    /// (compared case-insensitively).
    fn resolve(path: &str, existing: &[&str], links: &[(&str, &str)]) -> VolumeId {
        let links: HashMap<String, String> = links
            .iter()
            .map(|(k, v)| (k.to_ascii_uppercase(), v.to_string()))
            .collect();
        let existing: Vec<String> = existing.iter().map(|e| e.to_ascii_uppercase()).collect();
        let mut probe = |p: &str| {
            let up = p.to_ascii_uppercase();
            assert!(!netpath::is_network_path(p), "probed a network path: {p}");
            if let Some(t) = links.get(&up) {
                Probe::Link(t.clone())
            } else if up.len() == 3 || existing.contains(&up) {
                Probe::Plain
            } else {
                Probe::Missing
            }
        };
        resolve_output_volume(path, &mut probe)
    }

    /// Full decision for a writing run, as the collector makes it.
    fn run(output: &str, targets: &[char], allow: bool) -> Action {
        let t = set(targets);
        let vol = resolve(output, &[], &[]);
        decide(&check_output_volume(&vol, &t), &t, allow, true)
    }

    #[test]
    fn volume_of_forms() {
        assert_eq!(volume_of(r"C:\Evidence"), VolumeId::Drive('C'));
        assert_eq!(volume_of(r"c:\Evidence"), VolumeId::Drive('C'));
        assert_eq!(volume_of("e:/Evidence"), VolumeId::Drive('E'));
        assert_eq!(volume_of(r"\\?\D:\x"), VolumeId::Drive('D'));
        assert_eq!(volume_of(r"\\.\C:"), VolumeId::Drive('C'));
        assert_eq!(volume_of(r"\??\C:\dir"), VolumeId::Drive('C'));
        assert_eq!(
            volume_of(r"\\server\share\Evidence"),
            VolumeId::Network(netpath::REASON_UNC)
        );
        assert_eq!(
            volume_of(r"\\?\UNC\server\share"),
            VolumeId::Network(netpath::REASON_UNC)
        );
        assert!(matches!(
            volume_of(r"\\?\Volume{0123}\x"),
            VolumeId::Unknown(_)
        ));
        assert!(matches!(volume_of("relative"), VolumeId::Unknown(_)));
    }

    // ── Expected examples from the task ───────────────────────────────────────

    #[test]
    fn same_volume_output_is_refused() {
        assert!(matches!(
            run(r"C:\Evidence", &['C'], false),
            Action::Refuse(_)
        ));
    }

    #[test]
    fn other_volume_output_proceeds() {
        assert_eq!(run(r"E:\Evidence", &['C'], false), Action::Proceed);
    }

    #[test]
    fn drive_letter_case_is_ignored() {
        assert!(matches!(
            run(r"c:\Evidence", &['C'], false),
            Action::Refuse(_)
        ));
        assert!(matches!(
            run(r"C:\Evidence", &['c'], false),
            Action::Refuse(_)
        ));
    }

    #[test]
    fn unc_output_proceeds_with_existing_warning_only() {
        // The network warning itself is printed by the caller (PR1 behaviour);
        // the volume guard adds nothing and does not stop.
        let t = set(&['C']);
        let vol = resolve(r"\\server\share\Evidence", &[], &[]);
        assert_eq!(check_output_volume(&vol, &t), OutputVolume::Network);
        assert_eq!(
            decide(&OutputVolume::Network, &t, false, true),
            Action::Proceed
        );
    }

    #[test]
    fn same_volume_with_allow_flag_warns_and_proceeds() {
        match run(r"C:\Evidence", &['C'], true) {
            Action::Warn(msg) => {
                assert!(msg.contains("C:"), "{msg}");
                assert!(msg.contains(ALLOW_FLAG), "{msg}");
            }
            other => panic!("expected Warn, got {other:?}"),
        }
    }

    // ── Further cases ─────────────────────────────────────────────────────────

    #[test]
    fn any_target_on_the_output_volume_refuses() {
        assert!(matches!(
            run(r"D:\Evidence", &['C', 'D', 'E'], false),
            Action::Refuse(_)
        ));
        assert_eq!(
            run(r"F:\Evidence", &['C', 'D', 'E'], false),
            Action::Proceed
        );
    }

    #[test]
    fn dry_run_never_refuses() {
        let t = set(&['C']);
        let a = decide(&OutputVolume::Same('C'), &t, false, false);
        assert!(matches!(a, Action::Warn(_)), "{a:?}");
        let a = decide(&OutputVolume::Distinct('E'), &t, false, false);
        assert_eq!(a, Action::Proceed);
    }

    #[test]
    fn refusal_message_names_the_remedies() {
        let Action::Refuse(msg) = run(r"C:\Evidence", &['C'], false) else {
            panic!("expected Refuse");
        };
        assert!(msg.contains("another volume"), "{msg}");
        assert!(msg.contains(ALLOW_FLAG), "{msg}");
    }

    #[test]
    fn unknown_output_volume_is_refused_unless_allowed() {
        let t = set(&['C']);
        let vol = resolve(r"\\?\Volume{0123-abcd}\Evidence", &[], &[]);
        let check = check_output_volume(&vol, &t);
        assert!(matches!(check, OutputVolume::Unknown(_)));
        assert!(matches!(decide(&check, &t, false, true), Action::Refuse(_)));
        assert!(matches!(decide(&check, &t, true, true), Action::Warn(_)));
    }

    #[test]
    fn link_in_existing_parent_onto_target_volume_is_detected() {
        // E:\link -> C:\data ; output E:\link\Evidence (not created yet).
        let vol = resolve(r"E:\link\Evidence", &[], &[(r"E:\link", r"C:\data")]);
        assert_eq!(vol, VolumeId::Drive('C'));
    }

    #[test]
    fn junction_verbatim_target_and_nested_links_are_followed() {
        let vol = resolve(
            r"E:\a\b\Evidence\HOST_C_1",
            &[r"E:\a", r"D:\x"],
            &[(r"E:\a\b", r"\\?\D:\x\y"), (r"D:\x\y", r"C:\real")],
        );
        assert_eq!(vol, VolumeId::Drive('C'));
    }

    #[test]
    fn relative_link_target_is_resolved_against_its_folder() {
        let vol = resolve(
            r"E:\a\link\Evidence",
            &[r"E:\a", r"E:\other"],
            &[(r"E:\a\link", r"..\other")],
        );
        assert_eq!(vol, VolumeId::Drive('E'));
    }

    #[test]
    fn subst_drive_root_is_followed() {
        let vol = resolve(r"X:\Evidence", &[], &[(r"X:\", r"C:\substroot")]);
        assert_eq!(vol, VolumeId::Drive('C'));
    }

    #[test]
    fn link_to_network_is_network_and_not_probed() {
        let vol = resolve(
            r"E:\share\Evidence",
            &[],
            &[(r"E:\share", r"\\?\UNC\server\share")],
        );
        assert_eq!(vol, VolumeId::Network(netpath::REASON_UNC));
    }

    #[test]
    fn network_mapped_drive_root_is_network_and_not_walked() {
        let vol = resolve(
            r"Z:\Evidence",
            &[],
            &[(
                r"Z:\",
                r"\Device\LanmanRedirector\;Z:0000000000012345\server\share",
            )],
        );
        assert_eq!(vol, VolumeId::Network(netpath::REASON_UNC));
    }

    #[test]
    fn mount_point_to_volume_guid_is_unknown() {
        let vol = resolve(
            r"C:\mnt\usb\Evidence",
            &[r"C:\mnt"],
            &[(r"C:\mnt\usb", r"\\?\Volume{0123-abcd}\")],
        );
        assert!(matches!(vol, VolumeId::Unknown(_)), "{vol:?}");
    }

    #[test]
    fn link_loop_is_unknown() {
        let vol = resolve(
            r"E:\a\Evidence",
            &[],
            &[(r"E:\a", r"E:\b"), (r"E:\b", r"E:\a")],
        );
        assert!(matches!(vol, VolumeId::Unknown(_)), "{vol:?}");
    }

    #[test]
    fn opaque_reparse_point_is_unknown() {
        let mut probe = |p: &str| {
            if p.eq_ignore_ascii_case(r"E:\cloud") {
                Probe::Opaque("reparse".into())
            } else {
                Probe::Plain
            }
        };
        let vol = resolve_output_volume(r"E:\cloud\Evidence", &mut probe);
        assert!(matches!(vol, VolumeId::Unknown(_)));
    }

    #[test]
    fn walk_stops_at_first_missing_element() {
        let mut probed = Vec::new();
        let mut probe = |p: &str| {
            probed.push(p.to_owned());
            if p.len() == 3 {
                Probe::Plain
            } else {
                Probe::Missing
            }
        };
        let vol = resolve_output_volume(r"E:\new\deeper\Evidence", &mut probe);
        assert_eq!(vol, VolumeId::Drive('E'));
        assert_eq!(probed, vec![r"E:\".to_owned(), r"E:\new".to_owned()]);
    }

    #[test]
    fn stricter_prefers_refuse_then_warn() {
        let r = Action::Refuse("r".into());
        let w = Action::Warn("w".into());
        assert_eq!(stricter(Action::Proceed, w.clone()), w);
        assert_eq!(stricter(w.clone(), r.clone()), r);
        assert_eq!(stricter(r.clone(), Action::Proceed), r);
        assert_eq!(stricter(w.clone(), Action::Warn("x".into())), w);
    }

    // ── %AllNtfsDrives% exclusion (expected examples) ─────────────────────────

    /// One collection run, as main does it: exclude the output volume from
    /// the automatically expanded drives, then guard against explicit targets
    /// plus the drives kept. Returns (kept, excluded, action).
    fn plan(
        explicit: &[char],
        auto: &[char],
        output: &str,
        allow: bool,
    ) -> (Vec<char>, Vec<char>, Action) {
        let out = resolve(output, &[], &[]);
        let (kept, excluded) = exclude_output_volume(auto, &out, allow);
        let targets: BTreeSet<char> = explicit.iter().chain(kept.iter()).copied().collect();
        let action = decide(&check_output_volume(&out, &targets), &targets, allow, true);
        (kept, excluded, action)
    }

    #[test]
    fn auto_expanded_output_volume_is_excluded_and_run_proceeds() {
        let (kept, excluded, action) = plan(&[], &['C', 'E'], r"E:\Evidence", false);
        assert_eq!(kept, vec!['C']);
        assert_eq!(excluded, vec!['E']);
        assert_eq!(action, Action::Proceed);
        assert_eq!(
            exclusion_note(&excluded, false).as_deref(),
            Some("Output volume E: excluded from %AllNtfsDrives% collection targets")
        );
    }

    #[test]
    fn allow_flag_keeps_output_volume_and_warns() {
        let (kept, excluded, action) = plan(&[], &['C', 'E'], r"E:\Evidence", true);
        assert_eq!(kept, vec!['C', 'E']);
        assert!(excluded.is_empty());
        assert!(exclusion_note(&excluded, false).is_none());
        match action {
            Action::Warn(msg) => assert!(msg.contains(ALLOW_FLAG), "{msg}"),
            other => panic!("expected Warn, got {other:?}"),
        }
    }

    #[test]
    fn explicit_volume_on_output_is_refused() {
        // --volume E: (no automatic expansion happens with --volume).
        let (_, excluded, action) = plan(&['E'], &[], r"E:\Evidence", false);
        assert!(excluded.is_empty());
        assert!(matches!(action, Action::Refuse(_)), "{action:?}");
    }

    #[test]
    fn explicit_wins_over_automatic_expansion() {
        let (_, _, action) = plan(&['E'], &['C', 'E'], r"E:\Evidence", false);
        assert!(matches!(action, Action::Refuse(_)), "{action:?}");
        // Lower-case output drive letter: same result.
        let (_, _, action) = plan(&['E'], &['C', 'E'], r"e:\Evidence", false);
        assert!(matches!(action, Action::Refuse(_)), "{action:?}");
    }

    #[test]
    fn only_automatic_drive_is_output_leaves_no_ntfs_target() {
        let (kept, excluded, action) = plan(&[], &['E'], r"E:\Evidence", false);
        assert!(kept.is_empty());
        assert_eq!(excluded, vec!['E']);
        assert_eq!(action, Action::Proceed);
    }

    #[test]
    fn network_output_excludes_nothing_and_proceeds() {
        let (kept, excluded, action) = plan(&[], &['C'], r"\\server\share\Evidence", false);
        assert_eq!(kept, vec!['C']);
        assert!(excluded.is_empty());
        assert_eq!(action, Action::Proceed);
    }

    #[test]
    fn unknown_output_volume_excludes_nothing_and_is_still_refused() {
        let (kept, excluded, action) = plan(&[], &['C', 'E'], r"\\?\Volume{0123}\Evidence", false);
        assert_eq!(kept, vec!['C', 'E']);
        assert!(excluded.is_empty());
        assert!(matches!(action, Action::Refuse(_)), "{action:?}");
    }

    #[test]
    fn exclusion_compares_drive_letters_without_case() {
        let (kept, excluded) = exclude_output_volume(&['c', 'e'], &VolumeId::Drive('E'), false);
        assert_eq!(kept, vec!['c']);
        assert_eq!(excluded, vec!['e']);
        assert_eq!(
            exclusion_note(&['E'], true).as_deref(),
            Some("Output volume E: would be excluded from %AllNtfsDrives% collection targets")
        );
    }

    #[test]
    fn target_volumes_ignore_network_and_unknown() {
        let t = target_volumes([
            r"C:\Windows\System32\config\SAM",
            r"d:\data\*",
            r"\\server\share\x",
            "relative",
        ]);
        assert_eq!(t, set(&['C', 'D']));
    }
}
