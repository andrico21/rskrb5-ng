//! Ordered profile storage, independent of typed relation consumers.

use alloc::collections::{BTreeMap, BTreeSet};
use core::slice;

use super::{Config, EnctypeDefaults as _, EnctypeParseState, Error, Line, ParseMode, Realm};

/// A section/subsection path followed by its relation name.
type Key = Vec<String>;

/// The final relation and subsection paths, probed one path at a time.
///
/// Every probe counts as one unit of work in the linearity tests, and the set is private, so a
/// scan of every final scope cannot be written outside this type without bypassing it.
#[derive(Default)]
struct Finals(BTreeSet<Key>);

impl Finals {
    /// Whether exactly `path` is final.
    fn contains(&self, path: &[String]) -> bool {
        #[cfg(test)]
        super::fork_tests::bump(&super::fork_tests::FINAL_PROBES);
        self.0.contains(path)
    }

    /// Whether `path` or one of its prefixes is final: one probe per path element.
    fn covers(&self, path: &[String]) -> bool {
        (1..=path.len()).any(|length| {
            path.get(..length)
                .is_some_and(|prefix| self.contains(prefix))
        })
    }

    /// Record `path` as final.
    fn insert(&mut self, path: Key) {
        let _: bool = self.0.insert(path);
    }
}

/// The lines each realm contributes, gathered in one pass over the profile entries.
///
/// Gathering visits each entry once and taking a realm costs one probe, both counted by the
/// linearity tests: the per-realm scan of every entry that this replaces is quadratic.
struct RealmLines<'values>(BTreeMap<&'values str, Vec<Line>>);

impl<'values> RealmLines<'values> {
    /// The lines of every realm relation in `values`: the lists of servers whole, every other
    /// relation by its first value.
    fn gather(values: &'values BTreeMap<Key, Vec<Line>>) -> Self {
        let mut by_realm: BTreeMap<&str, Vec<Line>> = BTreeMap::new();
        for (path, lines) in values {
            #[cfg(test)]
            super::fork_tests::bump(&super::fork_tests::REALM_VISITS);
            if let [section, realm, key] = path.as_slice()
                && section == "realms"
            {
                let gathered = by_realm.entry(realm.as_str()).or_default();
                if matches!(
                    key.as_str(),
                    "kdc" | "admin_server" | "kpasswd_server" | "master_kdc" | "primary_kdc"
                ) {
                    gathered.extend_from_slice(lines);
                } else {
                    gathered.extend(lines.first().cloned());
                }
            }
        }
        Self(by_realm)
    }

    /// The lines of the realm `name`, which no later call returns again.
    fn take(&mut self, name: &str) -> Vec<Line> {
        #[cfg(test)]
        super::fork_tests::bump(&super::fork_tests::REALM_VISITS);
        self.0.remove(name).unwrap_or_default()
    }
}

/// Relations in source order and scopes closed against later contributions.
#[derive(Default)]
pub(super) struct Profile {
    /// Ordered values; scalar consumers select the first element.
    values: BTreeMap<Key, Vec<Line>>,
    /// Final relation or subsection paths.
    finals: Finals,
    /// Realm names in first appearance order, including empty realms.
    realms: Vec<String>,
    /// Section headers, including empty sections.
    sections: BTreeSet<String>,
    /// All admitted subsection paths, including empty ones.
    scopes: BTreeSet<Key>,
}

impl Profile {
    /// Whether a path has already been finalized.
    pub(super) fn closed(&self, path: &[String]) -> bool {
        self.finals.covers(path)
    }

    /// Check a child without rejecting the active block's own final marker.
    pub(super) fn child_closed(&self, path: &[String]) -> bool {
        self.finals.contains(path)
    }

    /// Close a scope after its defining block is complete.
    pub(super) fn finalize(&mut self, path: Key) {
        self.finals.insert(path);
    }

    /// Preserve realm appearance independently of relation sorting.
    pub(super) fn scope(&mut self, path: &[String]) {
        let first_sight = self.scopes.insert(path.to_vec());
        if let [section] = path {
            let _: bool = self.sections.insert(section.clone());
        }
        if first_sight
            && let [section, realm] = path
            && section == "realms"
        {
            self.realms.push(realm.clone());
        }
    }

    /// Append a relation; scalar selection happens only at the typed boundary.
    pub(super) fn relation(&mut self, path: Key, line: Line) {
        self.values.entry(path).or_default().push(line);
    }

    /// Decode supported relations without flattening nested profile paths.
    ///
    /// # Errors
    /// Returns typed value and encryption-policy errors from the selected relations.
    pub(super) fn finish(self, mode: ParseMode) -> Result<Config, Error> {
        let mut config = Config::new();
        config.libdefaults.enctype_parse_mode = mode;
        let mut enctypes = EnctypeParseState::default();
        for (path, values) in &self.values {
            if let [section, key] = path.as_slice()
                && let Some(first) = values.first()
            {
                match section.as_str() {
                    "libdefaults" => config
                        .libdefaults
                        .parse_lines(slice::from_ref(first), &mut enctypes)?,
                    "domain_realm" if super::unknown::domain_key_matchable(key) => {
                        let (_, value) = super::parse_assignment(first, "domain_realm")?;
                        drop(config.domain_realm.insert(key.clone(), value.to_owned()));
                    }
                    _ => {}
                }
            }
        }
        let mut realm_lines = RealmLines::gather(&self.values);
        for name in &self.realms {
            config
                .realms
                .push(Realm::parse(name, &realm_lines.take(name))?);
        }
        config.libdefaults.validate_explicit_enctypes(enctypes)?;
        if mode == ParseMode::Strict
            && let Some(diagnostic) = config.diagnostics().first()
        {
            return Err(diagnostic.clone().into_error());
        }
        let selected = self
            .values
            .keys()
            .filter_map(|path| match path.as_slice() {
                [section, key] if section == "libdefaults" => Some(key.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        super::libdefaults::classify(&mut config.libdefaults, &selected)?;
        super::section_decode::realms(&mut config, &self.values)?;
        super::section_decode::finish(&mut config, &self.values)?;
        for section in ["kdcdefaults", "dbmodules", "logging"] {
            if self.sections.contains(section) {
                super::section_decode::server(section, &mut config)?;
            }
        }
        super::unknown::report(&mut config, &self.sections, &self.values)?;
        super::unknown::empty_scopes(&mut config, &self.scopes)?;
        super::restrictions::config(&config)?;
        Ok(config)
    }
}
