//! Offers of newer setup questions turned down on this machine, so a check doesn't repeat one.
//!
//! Kept in the cache directory, not the policy: declining is one person's "not now", not a
//! project decision to commit.

use std::fs;
use std::path::Path;
use trustedlicenses_core::config::release;

const FILE: &str = "declined-setup-questions";

fn key(source: &Path) -> String {
    fs::canonicalize(source)
        .unwrap_or_else(|_| source.to_path_buf())
        .display()
        .to_string()
}

/// `(newest release declined, policy path)`, one per line.
fn entries(cache: &Path) -> Vec<(String, String)> {
    fs::read_to_string(cache.join(FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(version, path)| (version.to_owned(), path.to_owned()))
        .collect()
}

/// Whether questions from releases up to `newest` were declined for the policy at `source`.
pub fn declined(cache: Option<&Path>, source: &Path, newest: &str) -> bool {
    let Some(cache) = cache else {
        return false;
    };
    let key = key(source);
    entries(cache)
        .iter()
        .any(|(version, path)| *path == key && release(version) >= release(newest))
}

/// Remember that questions up to `newest` were declined for `source`. Returns whether that
/// was recorded.
pub fn remember(cache: Option<&Path>, source: &Path, newest: &str) -> bool {
    let Some(cache) = cache else {
        return false;
    };
    let key = key(source);
    if key.contains(['\t', '\n']) {
        return false;
    }
    let mut lines: Vec<String> = entries(cache)
        .into_iter()
        .filter(|(_, path)| *path != key)
        .map(|(version, path)| format!("{version}\t{path}"))
        .collect();
    lines.push(format!("{newest}\t{key}"));
    fs::create_dir_all(cache)
        .and_then(|()| fs::write(cache.join(FILE), lines.join("\n") + "\n"))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decline_covers_its_release_and_older_ones_for_that_policy_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache = tmp.path().join("cache");
        let policy = tmp.path().join("pyproject.toml");
        let other = tmp.path().join("other.toml");
        fs::write(&policy, "").expect("write");
        assert!(!declined(Some(&cache), &policy, "0.6.0"));
        assert!(remember(Some(&cache), &policy, "0.6.0"));
        assert!(declined(Some(&cache), &policy, "0.6.0"));
        assert!(declined(Some(&cache), &policy, "0.5.0"));
        assert!(!declined(Some(&cache), &policy, "0.7.0"));
        assert!(!declined(Some(&cache), &other, "0.6.0"));
        assert!(remember(Some(&cache), &other, "0.6.0"));
        assert!(remember(Some(&cache), &policy, "0.7.0"));
        assert!(declined(Some(&cache), &policy, "0.7.0"));
        assert!(declined(Some(&cache), &other, "0.6.0"));
        assert_eq!(entries(&cache).len(), 2);
    }

    #[test]
    fn without_a_cache_nothing_is_remembered() {
        let policy = Path::new("pyproject.toml");
        assert!(!remember(None, policy, "0.6.0"));
        assert!(!declined(None, policy, "0.6.0"));
    }
}
