//! `/`-separated folder paths, shared by every tree of things in folders (saved
//! sessions, macros). A store keeps a list of *explicit* folders (so empty ones
//! survive) and each item carries its own folder path; these helpers keep both in
//! step when folders are added, removed, or renamed.

use std::collections::BTreeSet;

/// Whether `path` is `folder` itself or anywhere beneath it.
pub fn is_within(path: &str, folder: &str) -> bool {
    path == folder || path.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'))
}

/// `path` re-rooted from folder `old` to `new` (`old/x` → `new/x`), or `None` if
/// it isn't within `old`.
pub fn repath(path: &str, old: &str, new: &str) -> Option<String> {
    if path == old {
        Some(new.to_owned())
    } else {
        path.strip_prefix(old)?.strip_prefix('/').map(|rest| format!("{new}/{rest}"))
    }
}

/// The distinct non-empty paths, sorted.
pub fn distinct<'a>(paths: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let set: BTreeSet<&str> = paths.into_iter().filter(|p| !p.is_empty()).collect();
    set.into_iter().map(str::to_owned).collect()
}

/// The distinct non-empty paths plus all their ancestors (`a/b/c` also yields
/// `a` and `a/b`), sorted so parents precede children.
pub fn with_ancestors<'a>(paths: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for path in paths.into_iter().filter(|p| !p.is_empty()) {
        let mut end = 0;
        for seg in path.split('/') {
            end += seg.len();
            set.insert(&path[..end]);
            end += 1; // the '/'
        }
    }
    set.into_iter().map(str::to_owned).collect()
}

/// Adds an explicit folder (trimmed). Returns whether it was new.
pub fn add(explicit: &mut Vec<String>, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() || explicit.iter().any(|f| f == name) {
        return false;
    }
    explicit.push(name.to_owned());
    true
}

/// Removes `name` and every folder beneath it from the explicit list.
pub fn remove(explicit: &mut Vec<String>, name: &str) {
    explicit.retain(|f| !is_within(f, name));
}

/// Renames `old` to `new` in the explicit list (re-pathing its subfolders) and
/// makes sure `new` is listed. Returns the trimmed new name, or `None` if the
/// rename is a no-op (empty or unchanged) — then callers should skip re-pathing
/// their items too.
pub fn rename<'a>(explicit: &mut Vec<String>, old: &str, new: &'a str) -> Option<&'a str> {
    let new = new.trim();
    if new.is_empty() || new == old {
        return None;
    }
    for folder in explicit.iter_mut() {
        if let Some(updated) = repath(folder, old, new) {
            *folder = updated;
        }
    }
    if !explicit.iter().any(|f| f == new) {
        explicit.push(new.to_owned());
    }
    Some(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn within_respects_segment_boundaries() {
        assert!(is_within("a", "a"));
        assert!(is_within("a/b", "a"));
        assert!(!is_within("ab", "a"), "a sibling with a common prefix isn't inside");
        assert!(!is_within("a", "a/b"));
    }

    #[test]
    fn repath_moves_the_subtree_only() {
        assert_eq!(repath("a", "a", "z").as_deref(), Some("z"));
        assert_eq!(repath("a/b/c", "a", "z").as_deref(), Some("z/b/c"));
        assert_eq!(repath("ab/c", "a", "z"), None);
        assert_eq!(repath("x", "a", "z"), None);
    }

    #[test]
    fn listing_dedupes_and_optionally_adds_ancestors() {
        let paths = ["b", "", "a/x/y", "b"];
        assert_eq!(distinct(paths), ["a/x/y", "b"]);
        assert_eq!(with_ancestors(paths), ["a", "a/x", "a/x/y", "b"]);
    }

    #[test]
    fn add_remove_rename() {
        let mut list = Vec::new();
        assert!(add(&mut list, " a "));
        assert!(!add(&mut list, "a"), "duplicates are ignored");
        assert!(add(&mut list, "a/b"));
        assert!(add(&mut list, "ab"));
        assert_eq!(rename(&mut list, "a", "z"), Some("z"));
        assert_eq!(list, ["z", "z/b", "ab"]);
        assert_eq!(rename(&mut list, "z", "z"), None);
        remove(&mut list, "z");
        assert_eq!(list, ["ab"]);
    }
}
