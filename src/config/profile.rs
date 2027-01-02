//! Ordered profile storage, independent of typed relation consumers.

use core::slice;

use super::{
    Config, EnctypeDefaults as _, EnctypeParseState, Error, Line, ParseMode, Realm,
    counted::{CountedList, CountedMap},
};

/// A section/subsection path followed by its relation name.
type Key = Vec<String>;

/// The final relation and subsection paths, probed one path at a time.
///
/// The linearity tests count the probes and, through [`CountedMap`], any walk: a scan of
/// every final scope for each header is quadratic.
#[derive(Default)]
struct Finals(CountedMap<Key, ()>);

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
        let _: Option<()> = self.0.insert(path, ());
    }
}

/// The lines each realm contributes, gathered in one walk of the profile entries: the lists of
/// servers whole, every other relation by its first value.
///
/// A realm's lines are then taken by one lookup: a scan of every entry for each realm is
/// quadratic.
fn realm_lines(values: &CountedMap<Key, Vec<Line>>) -> CountedMap<&str, Vec<Line>> {
    let mut by_realm: CountedMap<&str, Vec<Line>> = CountedMap::default();
    for (path, lines) in values.walk() {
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
    by_realm
}

/// Relations in source order and scopes closed against later contributions.
#[derive(Default)]
pub(super) struct Profile {
    /// Ordered values; scalar consumers select the first element.
    values: CountedMap<Key, Vec<Line>>,
    /// Final relation or subsection paths.
    finals: Finals,
    /// Realm names in first appearance order, including empty realms.
    realms: CountedList<String>,
    /// Section headers, including empty sections.
    sections: CountedMap<String, ()>,
    /// All admitted subsection paths, including empty ones.
    scopes: CountedMap<Key, ()>,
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
        let first_sight = self.scopes.insert(path.to_vec(), ()).is_none();
        if let [section] = path {
            let _: Option<()> = self.sections.insert(section.clone(), ());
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
        for (path, values) in self.values.walk() {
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
        // The realms stay out of `config` until the sections are decoded into them, so that
        // decoding reaches them only through counting calls.
        let mut lines_of = realm_lines(&self.values);
        let mut realms = CountedList::default();
        for name in self.realms.walk() {
            let lines = lines_of.remove(name.as_str()).unwrap_or_default();
            realms.push(Realm::parse(name, &lines)?);
        }
        config.libdefaults.validate_explicit_enctypes(enctypes)?;
        if mode == ParseMode::Strict
            && let Some(diagnostic) = config.diagnostics().first()
        {
            return Err(diagnostic.clone().into_error());
        }
        let selected = self
            .values
            .walk()
            .filter_map(|(path, _)| match path.as_slice() {
                [section, key] if section == "libdefaults" => Some(key.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        super::libdefaults::classify(&mut config.libdefaults, &selected)?;
        super::section_decode::realms(&mut realms, &mut config.libdefaults, &self.values)?;
        super::section_decode::finish(
            &mut realms,
            &mut config.capaths,
            &mut config.applications,
            &mut config.plugins,
            &mut config.libdefaults,
            &self.values,
        )?;
        config.realms = realms.into_vec();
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
