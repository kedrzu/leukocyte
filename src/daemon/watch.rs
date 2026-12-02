//! Reloading: each rules file (with its data file) and the config are re-read when they
//! change, found by a file-system watch on their directories and by a content check every tick
//! as a backstop.
//!
//! Directories are watched, not files: editors replace a file atomically, and a watch on the
//! replaced file would die with it.

use std::collections::HashSet;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};

use notify::{RecommendedWatcher, RecursiveMode, Watcher};

use crate::rules::{LoadError, RuleSet, data_path};

/// The content of a file as last seen: its hash, or `None` when it does not exist.
pub type Fingerprint = Option<u64>;

/// Reads a file whose absence is a valid state. `Ok(None)` when it does not exist.
pub fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn fingerprint(content: Option<&[u8]>) -> Fingerprint {
    content.map(|bytes| {
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        hasher.finish()
    })
}

/// What a [`RulesFile::refresh`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Refresh {
    /// The file and its data file are as they were.
    Unchanged,
    /// The file loaded; its rules are in force.
    Loaded,
    /// The file is gone; no rules from it.
    Removed,
    /// The file or its data file failed to load (or to be read); the previous rules stay in
    /// force.
    Failed(LoadError),
}

/// One rules file and the last valid rules loaded from it and its data file.
#[derive(Debug)]
pub struct RulesFile {
    path: PathBuf,
    data_path: PathBuf,
    rules: Option<RuleSet>,
    /// Whether the rules in force were loaded with a data file.
    with_data: bool,
    error: Option<LoadError>,
    /// The rules file's and the data file's content, as last seen.
    seen: Option<(Fingerprint, Fingerprint)>,
}

impl RulesFile {
    /// A file not read yet: the first [`refresh`](Self::refresh) loads it.
    pub fn new(path: PathBuf) -> Self {
        Self {
            data_path: data_path(&path),
            path,
            rules: None,
            with_data: false,
            error: None,
            seen: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the rules in force were loaded with a data file.
    pub fn with_data(&self) -> bool {
        self.rules.is_some() && self.with_data
    }

    /// The rules in force: the last version of the file that loaded.
    pub fn rules(&self) -> Option<&RuleSet> {
        self.rules.as_ref()
    }

    /// Why the current version of the file did not load.
    pub fn error(&self) -> Option<&LoadError> {
        self.error.as_ref()
    }

    /// Re-reads the file and its data file, and reloads them when either changed. A failure
    /// (a broken rules file, invalid JSON) keeps the previous rules in force; a deleted rules
    /// file drops them (an absent file means no rules), a deleted data file means `data = {}`.
    pub fn refresh(&mut self) -> Refresh {
        let name = self.path.display().to_string();
        let read = |path: &Path| {
            read_optional(path).map_err(|e| LoadError {
                file: name.clone(),
                message: format!("{}: {e}", path.display()),
            })
        };
        let (content, data) = match read(&self.path).and_then(|c| Ok((c, read(&self.data_path)?))) {
            Ok(read) => read,
            Err(error) => {
                // A read error is retried every tick; it is reported only when it is new.
                self.seen = None;
                return self.fail(error);
            }
        };
        let print = (
            fingerprint(content.as_deref()),
            fingerprint(data.as_deref()),
        );
        if self.seen == Some(print) {
            return Refresh::Unchanged;
        }
        self.seen = Some(print);
        let Some(content) = content else {
            self.rules = None;
            self.error = None;
            return Refresh::Removed;
        };
        let data_name = self.data_path.display().to_string();
        let data = data.as_deref().map(|d| (data_name.as_str(), d));
        match RuleSet::load_with_data(&name, &content, data) {
            Ok(rules) => {
                self.rules = Some(rules);
                self.with_data = data.is_some();
                self.error = None;
                Refresh::Loaded
            }
            Err(error) => self.fail(error),
        }
    }

    /// Records a failure; reported as [`Refresh::Failed`] only when it differs from the last
    /// one, so one broken edit is reported once.
    fn fail(&mut self, error: LoadError) -> Refresh {
        if self.error.as_ref() == Some(&error) {
            return Refresh::Unchanged;
        }
        self.error = Some(error.clone());
        Refresh::Failed(error)
    }
}

/// The watched directories. Without a watcher (it failed to start) the per-tick check alone
/// finds changes.
pub struct Watches {
    watcher: Option<RecommendedWatcher>,
    watched: HashSet<PathBuf>,
}

impl Watches {
    /// Starts a watcher that calls `on_change` with the paths of every event.
    pub fn new(on_change: impl Fn(Vec<PathBuf>) + Send + 'static) -> Result<Self, notify::Error> {
        let watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
            if let Ok(event) = event {
                on_change(event.paths);
            }
        })?;
        Ok(Self {
            watcher: Some(watcher),
            watched: HashSet::new(),
        })
    }

    /// No watcher: changes are found by the per-tick check only.
    pub fn none() -> Self {
        Self {
            watcher: None,
            watched: HashSet::new(),
        }
    }

    /// Watches exactly the directories of `wanted` that exist. Returns the errors of
    /// directories that could not be watched; they are retried on the next call.
    pub fn sync(&mut self, wanted: &[PathBuf]) -> Vec<(PathBuf, notify::Error)> {
        let Some(watcher) = &mut self.watcher else {
            return Vec::new();
        };
        let wanted: HashSet<&PathBuf> = wanted.iter().filter(|d| d.is_dir()).collect();
        let mut errors = Vec::new();
        let gone: Vec<PathBuf> = self
            .watched
            .iter()
            .filter(|d| !wanted.contains(d))
            .cloned()
            .collect();
        for dir in gone {
            // A directory that was deleted is no longer watched anyway.
            let _ = watcher.unwatch(&dir);
            self.watched.remove(&dir);
        }
        for dir in wanted {
            if self.watched.contains(dir) {
                continue;
            }
            match watcher.watch(dir, RecursiveMode::NonRecursive) {
                Ok(()) => {
                    self.watched.insert(dir.clone());
                }
                Err(e) => errors.push((dir.clone(), e)),
            }
        }
        errors
    }
}

/// Whether an event on `paths` may concern a rules file, a data file or the config: a `.lua`
/// or `.json` file, or `config.toml`. A false positive costs one reload that finds nothing
/// changed; a rules file named otherwise is still found by the per-tick check.
pub fn is_relevant(paths: &[PathBuf]) -> bool {
    paths.iter().any(|p| {
        p.file_name().is_some_and(|n| n == "config.toml")
            || p.extension().is_some_and(|e| e == "lua" || e == "json")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"return { api = 1, rules = { { name = "a", match = "needle-a" } } }"#;
    const VALID_B: &str = r#"return { api = 1, rules = { { name = "b", match = "needle-b" } } }"#;
    const BROKEN: &str = "return { api = 1, rules = { { name = 1 } } }";

    fn rule_names(file: &RulesFile) -> Vec<String> {
        file.rules()
            .map(|r| r.rules().iter().map(|r| r.name.clone()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn a_broken_edit_keeps_the_last_valid_rules_and_a_valid_edit_replaces_them() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("rules.lua");
        let mut file = RulesFile::new(path.clone());
        assert_eq!(file.refresh(), Refresh::Removed);
        assert!(file.rules().is_none());

        fs::write(&path, VALID).unwrap();
        assert_eq!(file.refresh(), Refresh::Loaded);
        assert_eq!(file.refresh(), Refresh::Unchanged);
        assert_eq!(rule_names(&file), ["a"]);

        fs::write(&path, BROKEN).unwrap();
        assert!(matches!(file.refresh(), Refresh::Failed(_)));
        assert_eq!(rule_names(&file), ["a"]);
        assert!(file.error().is_some());
        // Reported once.
        assert_eq!(file.refresh(), Refresh::Unchanged);

        fs::write(&path, VALID_B).unwrap();
        assert_eq!(file.refresh(), Refresh::Loaded);
        assert_eq!(rule_names(&file), ["b"]);
        assert!(file.error().is_none());

        fs::remove_file(&path).unwrap();
        assert_eq!(file.refresh(), Refresh::Removed);
        assert!(file.rules().is_none());
    }

    #[test]
    fn a_file_broken_from_the_start_has_no_rules_and_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("rules.lua");
        fs::write(&path, BROKEN).unwrap();
        let mut file = RulesFile::new(path);
        assert!(matches!(file.refresh(), Refresh::Failed(_)));
        assert!(file.rules().is_none());
        assert!(file.error().is_some());
    }

    #[test]
    fn the_data_file_reloads_with_its_rules_and_invalid_json_keeps_the_last_valid_rules() {
        const USES_DATA: &str = r#"return { api = 1, rules = {
            { name = data.name or "none", match = "needle-a" } } }"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("team.lua");
        let data = tmp.path().join("team.json");
        fs::write(&path, USES_DATA).unwrap();
        let mut file = RulesFile::new(path);
        assert_eq!(file.refresh(), Refresh::Loaded);
        assert_eq!(rule_names(&file), ["none"]);
        assert!(!file.with_data());

        fs::write(&data, r#"{ "name": "from-data" }"#).unwrap();
        assert_eq!(file.refresh(), Refresh::Loaded);
        assert_eq!(rule_names(&file), ["from-data"]);
        assert!(file.with_data());

        fs::write(&data, "{ not json").unwrap();
        let Refresh::Failed(error) = file.refresh() else {
            panic!("invalid JSON loaded");
        };
        assert!(error.message.contains("invalid JSON"), "{error}");
        assert_eq!(rule_names(&file), ["from-data"]);
        assert_eq!(file.refresh(), Refresh::Unchanged);

        fs::remove_file(&data).unwrap();
        assert_eq!(file.refresh(), Refresh::Loaded);
        assert_eq!(rule_names(&file), ["none"]);
        assert!(file.error().is_none());
    }

    #[test]
    fn only_rules_data_and_config_events_are_relevant() {
        assert!(is_relevant(&[PathBuf::from("/r/.leukocyte/rules.lua")]));
        assert!(is_relevant(&[PathBuf::from("/r/.leukocyte/rules.json")]));
        assert!(is_relevant(&[PathBuf::from("/c/config.toml")]));
        assert!(!is_relevant(&[PathBuf::from(
            "/r/.leukocyte/rules.lua.swp"
        )]));
    }
}
