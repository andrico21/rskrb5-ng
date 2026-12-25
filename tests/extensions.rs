//! Extension registry: order, `[plugins]` selection, `module` resolution and
//! the validation every provider output passes.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;
    use core::{error::Error, fmt::Debug, iter};
    use std::{env, fs, process, sync::Mutex};

    use rskrb5_ng::{
        ccache::Principal,
        config::{Config, MAX_INCLUDE_BYTES, ParseMode},
        error::{Any, Config as ConfigError, Extensions as Failure, Keytab as KeytabError},
        extensions::{
            CacheCandidate, CacheSelector, Decision, Event, Extension, GssMechanism, HostRealm,
            HostnameSelector, Interface, K5Identity, LibraryObserver, LocalAuth, LocateRequest,
            LocateService, LocateTransport, Priority, ProfileProvider, ProviderError, RealmQuery,
            RealmSelector, Refusal, Registry, Selection, SelectionRequest, ServerAddress,
            ServerLocator, StoreProvider,
        },
        keytab::stores::{KeyStore, KeytabType},
    };

    /// A selector with a fixed id, priority and answer.
    struct Fixed {
        /// Its id.
        id: String,
        /// Its priority.
        priority: Priority,
        /// Its answer; `None` fails.
        answer: Option<Selection>,
    }

    impl CacheSelector for Fixed {
        fn id(&self) -> &str {
            &self.id
        }

        fn priority(&self) -> Priority {
            self.priority
        }

        fn choose(&self, _request: &SelectionRequest<'_>) -> Result<Selection, ProviderError> {
            self.answer.clone().ok_or_else(|| "selector failed".into())
        }
    }

    /// A heuristic selector registration.
    fn selector(id: &str, answer: Option<Selection>) -> Extension {
        Extension::CacheSelector(Arc::new(Fixed {
            id: id.to_owned(),
            priority: Priority::Heuristic,
            answer,
        }))
    }

    /// A profile provider that returns fixed text and records its residuals.
    struct Profile {
        /// The text it returns; `None` fails.
        text: Option<String>,
        /// The residuals it was given.
        seen: Mutex<Vec<String>>,
    }

    impl ProfileProvider for Profile {
        fn id(&self) -> &'static str {
            "site"
        }

        fn profile(&self, residual: &str) -> Result<String, ProviderError> {
            self.seen
                .lock()
                .map_err(|_poisoned| "poisoned")?
                .push(residual.to_owned());
            self.text
                .clone()
                .ok_or_else(|| "profile unavailable".into())
        }
    }

    /// A registry with the `site` profile provider, and a handle on it.
    fn with_profile(text: Option<&str>) -> Result<(Registry, Arc<Profile>), Box<dyn Error>> {
        let provider = Arc::new(Profile {
            text: text.map(str::to_owned),
            seen: Mutex::new(Vec::new()),
        });
        let mut registry = Registry::new();
        registry.register(Extension::ProfileProvider(Arc::<Profile>::clone(&provider)))?;
        Ok((registry, provider))
    }

    /// An observer that records every event.
    #[derive(Default)]
    struct Recorder {
        /// The events, rendered.
        events: Mutex<Vec<String>>,
    }

    impl LibraryObserver for Recorder {
        fn id(&self) -> &'static str {
            "recorder"
        }

        fn observe(&self, event: &Event<'_>) {
            if let Ok(mut events) = self.events.lock() {
                events.push(format!("{event:?}"));
            }
        }
    }

    /// The host-based server `HTTP/<host>@<realm>`.
    fn web(host: &str, realm: &str) -> Principal {
        Principal::new(realm, 3, vec!["HTTP".to_owned(), host.to_owned()])
    }

    /// A cache candidate for `name@realm`.
    fn cache(name: &str, realm: &str) -> CacheCandidate {
        CacheCandidate::new(
            format!("MEMORY:{name}"),
            Principal::new(realm, 1, vec![name.to_owned()]),
        )
    }

    /// Whether `failure` refuses the output of the provider `provider` of `interface`.
    fn refuses_output(failure: &Failure, interface: Interface, provider: &str) -> bool {
        matches!(
            failure,
            Failure::MalformedOutput { interface: found, id, reason: _ }
                if *found == interface && id == provider
        )
    }

    /// Whether `failure` refuses the registration of the provider `provider` of `interface`.
    fn refuses_registration(failure: &Failure, interface: Interface, provider: &str) -> bool {
        matches!(
            failure,
            Failure::InvalidRegistration { interface: found, id, reason: _ }
                if *found == interface && id == provider
        )
    }

    /// A registry that holds a fresh recorder as its observer.
    fn observed() -> Result<(Registry, Arc<Recorder>), Box<dyn Error>> {
        let mut registry = Registry::new();
        let recorder = watch(&mut registry)?;
        Ok((registry, recorder))
    }

    /// Register a fresh recorder as an observer of `registry`.
    fn watch(registry: &mut Registry) -> Result<Arc<Recorder>, Box<dyn Error>> {
        let recorder = Arc::new(Recorder::default());
        registry.register(Extension::LibraryObserver(Arc::<Recorder>::clone(
            &recorder,
        )))?;
        Ok(recorder)
    }

    /// The events `recorder` holds so far, rendered.
    fn recorded(recorder: &Recorder) -> Result<Vec<String>, Box<dyn Error>> {
        Ok(recorder
            .events
            .lock()
            .map_err(|_poisoned| "poisoned")?
            .clone())
    }

    /// The events one consulted provider leaves: `Consulted`, then `Chosen` or the refusal.
    fn consulted_then(interface: Interface, id: &str, refusal: Option<Refusal>) -> Vec<String> {
        let last = refusal.map_or(Event::Chosen { interface, id }, |reason| Event::Refused {
            interface,
            id,
            reason,
        });
        [Event::Consulted { interface, id }, last]
            .iter()
            .map(|event| format!("{event:?}"))
            .collect()
    }

    /// The events one consulted provider that declines leaves: `Consulted`, then `Declined`.
    fn consulted_declined(interface: Interface, id: &str) -> Vec<String> {
        [
            Event::Consulted { interface, id },
            Event::Declined { interface, id },
        ]
        .iter()
        .map(|event| format!("{event:?}"))
        .collect()
    }

    /// How a driver treats one output of a provider.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Verdict {
        /// The output is chosen unchanged.
        Accepted,
        /// The output is refused as malformed.
        Malformed,
        /// The output is refused as over its bound.
        TooLarge,
    }

    impl Verdict {
        /// The refusal the observers see; `None` when the output is chosen.
        fn refusal(self) -> Option<Refusal> {
            match self {
                Self::Accepted => None,
                Self::Malformed => Some(Refusal::Malformed),
                Self::TooLarge => Some(Refusal::TooLarge),
            }
        }
    }

    /// Check `result` against `verdict` for the provider `provider` of `interface`: the output
    /// itself when accepted, otherwise exactly the refusal the verdict names.
    fn check_verdict<T>(
        result: Result<T, Failure>,
        verdict: Verdict,
        accepted: &T,
        (interface, provider): (Interface, &str),
        row: &str,
    ) -> Result<(), Box<dyn Error>>
    where
        T: PartialEq + Debug,
    {
        match (verdict, result) {
            (Verdict::Accepted, Ok(value)) => assert_eq!(&value, accepted, "{row}"),
            (Verdict::Accepted, Err(failure)) => {
                return Err(format!("{row} refused: {failure}").into());
            }
            (Verdict::Malformed, Err(failure)) => assert!(
                refuses_output(&failure, interface, provider),
                "{row}: {failure}"
            ),
            (Verdict::TooLarge, Err(failure)) => assert!(
                matches!(
                    &failure,
                    Failure::OutputTooLarge { interface: found, id, limit: 32 }
                        if *found == interface && id == provider
                ),
                "{row}: {failure}"
            ),
            (Verdict::Malformed | Verdict::TooLarge, Ok(value)) => {
                return Err(format!("{row} accepted: {value:?}").into());
            }
        }
        Ok(())
    }

    /// Every Unicode control character (general category `Cc`), found by program.
    fn controls() -> Vec<char> {
        (0_u32..=0x0010_ffff)
            .filter_map(char::from_u32)
            .filter(|ch| ch.is_control())
            .collect()
    }

    /// Every `White_Space` character that is not a control character, found by program.
    fn spaces() -> Vec<char> {
        (0_u32..=0x0010_ffff)
            .filter_map(char::from_u32)
            .filter(|ch| ch.is_whitespace() && !ch.is_control())
            .collect()
    }

    /// The characters the grids try: Latin-1, every white-space character and three characters of
    /// the higher planes.
    fn probes() -> Vec<char> {
        let mut chars: Vec<char> = (0_u8..=0xff_u8).map(char::from).collect();
        chars.extend(spaces().into_iter().filter(|ch| u32::from(*ch) > 0xff));
        chars.extend(['\u{4e2d}', '\u{1f600}', '\u{10ffff}']);
        chars
    }

    /// `ch` as the first, a middle and the last character of a three-character text.
    fn at_each_position(ch: char) -> [String; 3] {
        [format!("{ch}ab"), format!("a{ch}b"), format!("ab{ch}")]
    }

    /// The control and white-space characters the probes leave out.
    fn untried() -> Vec<char> {
        let tried = probes();
        controls()
            .into_iter()
            .chain(spaces())
            .filter(|ch| !tried.contains(ch))
            .collect()
    }

    /// The classes the grids below walk are the ones the validators name.
    #[test]
    fn character_classes_are_complete() {
        assert_eq!(controls().len(), 65, "C0, DEL and C1");
        assert_eq!(spaces().len(), 19, "White_Space without the controls");
        assert_eq!(untried(), Vec::<char>::new(), "the grids try every one");
    }

    /// Providers keep their registration order; the built-ins use MIT's order.
    #[test]
    fn registration_order_is_deterministic() -> Result<(), Box<dyn Error>> {
        let mut registry = Registry::new();
        for id in ["c", "a", "b"] {
            registry.register(selector(id, Some(Selection::NoHandle)))?;
        }
        let config = Config::parse("")?;
        assert_eq!(
            registry.ids(Interface::CacheSelector),
            ["c", "a", "b"],
            "ids"
        );
        assert_eq!(
            registry.enabled(Interface::CacheSelector, &config),
            ["c", "a", "b"],
            "enabled"
        );
        let builtins = Registry::with_builtins(Some(K5Identity::from_bytes(Vec::new())));
        assert_eq!(
            builtins.ids(Interface::CacheSelector),
            ["k5identity", "realm", "hostname"],
            "MIT order"
        );
        assert_eq!(
            Registry::with_builtins(None).ids(Interface::CacheSelector),
            ["realm", "hostname"],
            "no identity file"
        );
        Ok(())
    }

    /// Whether a cache selector with the id `id` registers.
    fn id_registers(id: &str) -> bool {
        Registry::new()
            .register(selector(id, Some(Selection::NoHandle)))
            .is_ok()
    }

    /// A repeated id is refused per interface; ids are validated and bounded.
    #[test]
    fn duplicate_and_invalid_ids_are_refused() -> Result<(), Box<dyn Error>> {
        let mut registry = Registry::with_builtins(None);
        let duplicate = registry
            .register(selector("realm", Some(Selection::NoHandle)))
            .err()
            .ok_or("duplicate accepted")?;
        assert!(
            matches!(&duplicate, Failure::DuplicateId { interface: Interface::CacheSelector, id } if id == "realm"),
            "{duplicate}"
        );
        registry.register(selector("Realm", Some(Selection::NoHandle)))?;
        let long = "x".repeat(65);
        for id in ["", "a:b", "a b", "a/b", "a=b", "a\u{e9}b", long.as_str()] {
            let failure = registry
                .register(selector(id, Some(Selection::NoHandle)))
                .err()
                .ok_or("invalid id accepted")?;
            assert!(
                matches!(
                    &failure,
                    Failure::InvalidId { interface: Interface::CacheSelector, id: refused }
                        if refused == id
                ),
                "{id}: {failure}"
            );
        }
        let mut accepted = Registry::new();
        let widest = "x".repeat(64);
        for id in [widest.as_str(), "a_b", "a.b", "a-b", "0Z9"] {
            accepted.register(selector(id, Some(Selection::NoHandle)))?;
        }
        // Every probe character at the first, a middle and the last position of an id: exactly the
        // documented class is accepted (`.x`, `x.`, `-x`, `x-`, `_x` and `x_` among it).
        let class = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-";
        for ch in probes() {
            for probe in at_each_position(ch) {
                assert_eq!(id_registers(&probe), class.contains(ch), "{probe:?}");
            }
        }
        for id in [".", "..", "-", "_", "-.", "_-", "a.", "a-", "a_"] {
            assert!(id_registers(id), "{id:?} is in the class");
        }
        let mut full = Registry::new();
        for index in 0_i32..32_i32 {
            full.register(selector(&format!("s{index}"), Some(Selection::NoHandle)))?;
        }
        let failure = full
            .register(selector("one-more", Some(Selection::NoHandle)))
            .err()
            .ok_or("bound ignored")?;
        assert!(
            matches!(
                failure,
                Failure::TooManyProviders {
                    interface: _,
                    limit: 32
                }
            ),
            "{failure}"
        );
        Ok(())
    }

    /// `disable` removes, `enable_only` keeps and reorders, names match exactly.
    #[test]
    fn plugins_disable_and_enable_only() -> Result<(), Box<dyn Error>> {
        let mut registry = Registry::with_builtins(Some(K5Identity::from_bytes(Vec::new())));
        registry.register(selector("mine", Some(Selection::NoHandle)))?;
        for (body, expected) in [
            ("disable = realm", vec!["k5identity", "hostname", "mine"]),
            (
                "disable = realm\n disable = mine",
                vec!["k5identity", "hostname"],
            ),
            (
                "disable = REALM",
                vec!["k5identity", "realm", "hostname", "mine"],
            ),
            (
                "enable_only = mine\n enable_only = realm",
                vec!["mine", "realm"],
            ),
            ("enable_only = absent", vec![]),
            (
                "disable = mine\n enable_only = mine\n enable_only = hostname",
                vec!["hostname"],
            ),
        ] {
            let config = Config::parse(&format!("[plugins]\n ccselect = {{\n {body}\n }}\n"))?;
            assert_eq!(
                registry.enabled(Interface::CacheSelector, &config),
                expected,
                "{body}"
            );
        }
        let unrelated = Config::parse("[plugins]\n CCSELECT = {\n disable = realm\n }\n")?;
        assert_eq!(
            registry.enabled(Interface::CacheSelector, &unrelated),
            ["k5identity", "realm", "hostname", "mine"],
            "interface names match exactly"
        );
        Ok(())
    }

    /// Authoritative selectors run first, then heuristic ones in enabled order.
    #[test]
    fn selection_order_and_priority() -> Result<(), Box<dyn Error>> {
        let caches = [cache("alice", "A.ORG"), cache("bob", "EXAMPLE.ORG")];
        let mut registry = Registry::new();
        registry.register(selector("guess", Some(Selection::Cache(0))))?;
        registry.register(Extension::CacheSelector(Arc::new(Fixed {
            id: "knows".to_owned(),
            priority: Priority::Authoritative,
            answer: Some(Selection::Cache(1)),
        })))?;
        let config = Config::parse("")?;
        let server = web("www.example.org", "EXAMPLE.ORG");
        assert_eq!(
            registry.select_cache(&config, &server, &caches)?,
            Selection::Cache(1),
            "authoritative first"
        );
        let disabled = Config::parse("[plugins]\n ccselect = {\n disable = knows\n }\n")?;
        assert_eq!(
            registry.select_cache(&disabled, &server, &caches)?,
            Selection::Cache(0),
            "disabled selector skipped"
        );
        // An unset or empty default realm reaches a selector as none.
        let spy = Arc::new(Spy(Mutex::new(Vec::new())));
        let mut watching = Registry::new();
        watching.register(Extension::CacheSelector(Arc::<Spy>::clone(&spy)))?;
        for text in [
            "",
            "[libdefaults]\n default_realm =\n",
            "[libdefaults]\n default_realm = D.ORG\n",
        ] {
            drop(watching.select_cache(&Config::parse(text)?, &server, &caches)?);
        }
        assert_eq!(
            *spy.0.lock().map_err(|_poisoned| "poisoned")?,
            [None, None, Some("D.ORG".to_owned())],
            "default realm"
        );
        Ok(())
    }

    /// A selector that records the default realm of each request and answers nothing.
    struct Spy(Mutex<Vec<Option<String>>>);

    impl CacheSelector for Spy {
        fn id(&self) -> &'static str {
            "spy"
        }

        fn choose(&self, request: &SelectionRequest<'_>) -> Result<Selection, ProviderError> {
            self.0
                .lock()
                .map_err(|_poisoned| "poisoned")?
                .push(request.default_realm.map(str::to_owned));
            Ok(Selection::NoHandle)
        }
    }

    /// The `realm` and `hostname` built-ins follow MIT's rules.
    #[test]
    fn realm_and_hostname_builtins() -> Result<(), Box<dyn Error>> {
        let caches = [
            cache("alice", "ORG"),
            cache("bob", "EXAMPLE.ORG"),
            cache("carol", "WWW.EXAMPLE.ORG"),
        ];
        let registry = Registry::with_builtins(None);
        let config = Config::parse("")?;
        for (server, expected) in [
            (web("www.example.org", ""), Selection::Cache(2)),
            (web("mail.example.org", ""), Selection::Cache(1)),
            (web("host.other.net", ""), Selection::NoHandle),
            (web("x", "EXAMPLE.ORG"), Selection::Cache(1)),
            (
                Principal::new("", 1, vec!["a".to_owned(), "www.example.org".to_owned()]),
                Selection::NoHandle,
            ),
        ] {
            assert_eq!(
                registry.select_cache(&config, &server, &caches)?,
                expected,
                "{}",
                server.principal_string()
            );
        }
        // Realms are compared exactly (MIT `ccselect_realm.c:65`, `data_eq`); an empty server realm
        // is a referral realm and gets no answer (`ccselect_realm.c:53`); a cache with an empty
        // realm is no domain tail of any host, also an empty one or one that ends in a dot (stricter
        // than `ccselect_hostname.c:101`, which matches the empty tail in both).
        let empty = [cache("a", "")];
        let lower = [cache("a", "example.org")];
        for (server, candidates, row) in [
            (
                web("h.example.org", ""),
                &empty[..],
                "an empty server realm",
            ),
            (
                web("www.other.net", "EXAMPLE.ORG"),
                &lower,
                "a realm in another case",
            ),
            (
                web("h.example.org.", ""),
                &empty,
                "an empty cache realm after a dot",
            ),
            (
                web("", ""),
                &empty,
                "an empty cache realm for an empty host",
            ),
            (
                web("", "R"),
                &empty,
                "an empty cache realm for an empty host in a realm",
            ),
            (web(".", ""), &empty, "an empty cache realm for a lone dot"),
        ] {
            assert_eq!(
                registry.select_cache(&config, &server, candidates)?,
                Selection::NoHandle,
                "{row}"
            );
        }
        assert!(
            matches!(
                RealmSelector::new().choose(&request(&web("x", ""), &caches)),
                Ok(Selection::NoHandle)
            ),
            "realm needs a server realm"
        );
        assert!(
            matches!(
                HostnameSelector::new().choose(&request(&web("x.ORG", "Z"), &caches)),
                Ok(Selection::Cache(0))
            ),
            "host itself"
        );
        Ok(())
    }

    /// The `hostname` built-in chooses no cache for a host with a NUL byte.
    ///
    /// This holds wherever the NUL is. MIT upper-cases only the bytes before
    /// the NUL and compares the rest as they are (`ccselect_hostname.c:74-80`).
    #[test]
    fn hostname_builtin_refuses_a_host_with_a_nul() -> Result<(), Box<dyn Error>> {
        let registry = Registry::with_builtins(None);
        let config = Config::parse("")?;
        for (host, realm) in [
            ("\0.example.org", "EXAMPLE.ORG"),
            ("a\0b.example.org", "EXAMPLE.ORG"),
            ("a\0b.example.org", "example.org"),
            ("a.b\0c.example.org", "EXAMPLE.ORG"),
            ("a.b\0c.example.org", "B\0C.EXAMPLE.ORG"),
            ("h.example.org\0", "EXAMPLE.ORG\0"),
            ("\0", "\0"),
        ] {
            let server = web(host, "OTHER");
            let caches = [cache("c", realm)];
            assert_eq!(
                registry.select_cache(&config, &server, &caches)?,
                Selection::NoHandle,
                "{host:?} {realm:?}"
            );
            assert!(
                matches!(
                    HostnameSelector::new().choose(&request(&server, &caches)),
                    Ok(Selection::NoHandle)
                ),
                "{host:?} {realm:?}"
            );
        }
        // The same host without its NUL still chooses its realm.
        let caches = [cache("c", "EXAMPLE.ORG")];
        assert_eq!(
            registry.select_cache(&config, &web("ab.example.org", "OTHER"), &caches)?,
            Selection::Cache(0),
            "control"
        );
        Ok(())
    }

    /// `[plugins] ccselect` controls are effective over the built-in selectors
    /// (MIT-config-54): Strict mode accepts them, a disabled `realm` selector
    /// is not consulted, and `enable_only` keeps only `hostname`.
    #[test]
    fn disabled_builtin_ccselect_is_not_consulted() -> Result<(), Box<dyn Error>> {
        // Given the built-in selectors and a server whose realm names a cache.
        let caches = [
            cache("bob", "EXAMPLE.ORG"),
            cache("carol", "WWW.EXAMPLE.ORG"),
        ];
        let registry = Registry::with_builtins(None);
        let server = web("www.example.org", "EXAMPLE.ORG");
        let strict = |controls: &str| {
            Config::parse_with_mode(
                &format!("[plugins]\n ccselect = {{\n {controls}\n }}\n"),
                ParseMode::Strict,
            )
        };
        // When the realm selector is disabled, or only `hostname` is enabled.
        let chosen = [
            registry.select_cache(&Config::parse("")?, &server, &caches)?,
            registry.select_cache(&strict("disable = realm")?, &server, &caches)?,
            registry.select_cache(&strict("enable_only = hostname")?, &server, &caches)?,
            registry.select_cache(&strict("enable_only = k5identity")?, &server, &caches)?,
        ];
        // Then the realm selector answers by default, the hostname selector
        // without it, and no selector when only an absent one is enabled.
        assert_eq!(
            chosen,
            [
                Selection::Cache(0),
                Selection::Cache(1),
                Selection::Cache(1),
                Selection::NoHandle
            ]
        );
        Ok(())
    }

    /// A request outside the driver, for calling a selector directly.
    fn request<'request>(
        server: &'request Principal,
        caches: &'request [CacheCandidate],
    ) -> SelectionRequest<'request> {
        SelectionRequest::new(server, caches, None)
    }

    /// `k5identity` names a cache or, without one, the principal it wants.
    #[test]
    fn k5identity_builtin_through_the_registry() -> Result<(), Box<dyn Error>> {
        let file = b"bob@EXAMPLE.ORG host=*.example.org\ndave realm=OTHER.ORG\n".to_vec();
        let registry = Registry::with_builtins(Some(K5Identity::from_bytes(file)));
        let config = Config::parse("[libdefaults]\n default_realm = HOME.ORG\n")?;
        let caches = [cache("alice", "EXAMPLE.ORG"), cache("bob", "EXAMPLE.ORG")];
        assert_eq!(
            registry.select_cache(&config, &web("www.example.org", "EXAMPLE.ORG"), &caches)?,
            Selection::Cache(1),
            "authoritative k5identity beats realm"
        );
        assert_eq!(
            registry.select_cache(&config, &web("www.other.org", "OTHER.ORG"), &caches)?,
            Selection::Principal(Box::new(Principal::new(
                "HOME.ORG",
                1,
                vec!["dave".to_owned()]
            ))),
            "wanted principal without a cache"
        );
        assert_eq!(
            registry.select_cache(&config, &web("www.else.org", "EXAMPLE.ORG"), &caches)?,
            Selection::Cache(0),
            "no line: heuristic realm"
        );
        // A cache is the wanted principal's when realm and components are equal, whatever its
        // name type (MIT `krb5_principal_compare`): bob of another realm is not.
        let server = web("www.example.org", "EXAMPLE.ORG");
        let typed = CacheCandidate::new(
            "MEMORY:typed",
            Principal::new("EXAMPLE.ORG", 2, vec!["bob".to_owned()]),
        );
        assert_eq!(
            registry.select_cache(&config, &server, &[typed])?,
            Selection::Cache(0),
            "name type ignored"
        );
        assert_eq!(
            registry.select_cache(&config, &server, &[cache("bob", "OTHER.ORG")])?,
            Selection::Principal(Box::new(Principal::new(
                "EXAMPLE.ORG",
                1,
                vec!["bob".to_owned()]
            ))),
            "another realm is another principal"
        );
        assert_eq!(
            registry.select_cache(
                &config,
                &server,
                &[cache("bob", "EXAMPLE.ORG"), cache("bob", "EXAMPLE.ORG")]
            )?,
            Selection::Cache(0),
            "the first cache of the wanted principal"
        );
        Ok(())
    }

    /// The file form reads at every selection; a missing file is no answer and
    /// an oversized one fails.
    #[test]
    fn k5identity_reads_its_file() -> Result<(), Box<dyn Error>> {
        let directory = env::temp_dir().join(format!("rskrb5-k5identity-{}", process::id()));
        fs::create_dir_all(&directory)?;
        let path = directory.join(".k5identity");
        let selector = K5Identity::new(&path);
        let caches = [cache("bob", "EXAMPLE.ORG")];
        let server = web("www.example.org", "EXAMPLE.ORG");
        let missing = selector.choose(&SelectionRequest::new(&server, &caches, None));
        fs::write(&path, "bob@EXAMPLE.ORG\n")?;
        let present = selector.choose(&SelectionRequest::new(&server, &caches, None));
        fs::write(&path, vec![b'#'; 0x0001_0001])?;
        let oversized = selector.choose(&SelectionRequest::new(&server, &caches, None));
        fs::remove_dir_all(&directory)?;
        assert!(matches!(missing, Ok(Selection::NoHandle)), "missing file");
        assert!(matches!(present, Ok(Selection::Cache(0))), "file read");
        assert!(oversized.is_err(), "oversized file refused");
        Ok(())
    }

    /// A `.k5identity` text of exactly the size bound is read.
    #[test]
    fn k5identity_at_its_size_bound_is_read() -> Result<(), ProviderError> {
        let mut file = b"bob@EXAMPLE.ORG\n".to_vec();
        file.extend("#\n".repeat(0x7ff8).bytes());
        assert_eq!(file.len(), 0x0001_0000);
        let caches = [cache("bob", "EXAMPLE.ORG")];
        let server = web("www.example.org", "EXAMPLE.ORG");
        let chosen = K5Identity::from_bytes(file).choose(&request(&server, &caches))?;
        assert_eq!(chosen, Selection::Cache(0));
        Ok(())
    }

    /// `[[:class:]]` brackets match their POSIX class, and `service=` binds
    /// only a host-based server (MIT `ccselect_k5identity.c:68-82`).
    #[test]
    fn k5identity_classes_and_service_constraint() -> Result<(), ProviderError> {
        let wanted = Selection::Principal(Box::new(Principal::new(
            "EXAMPLE.ORG",
            1,
            vec!["user".to_owned()],
        )));
        for (class, member, other) in [
            ("alnum", 'a', '!'),
            ("alpha", 'a', '1'),
            ("blank", '\t', '\n'),
            ("cntrl", '\u{1}', 'a'),
            ("digit", '7', 'a'),
            ("graph", '!', ' '),
            ("lower", 'a', 'A'),
            ("print", ' ', '\u{1}'),
            ("punct", '!', 'a'),
            ("punct", '-', 'a'),
            ("space", '\n', 'a'),
            ("space", '\u{b}', 'a'),
            ("space", '\u{c}', 'a'),
            ("upper", 'A', 'a'),
            ("xdigit", 'f', 'g'),
        ] {
            // Given a line whose realm pattern holds the class between two letters.
            let file = format!("user@EXAMPLE.ORG realm=X[[:{class}:]]Y\n").into_bytes();
            let selector = K5Identity::from_bytes(file);
            let against = |byte: char| {
                let server = Principal::new(
                    format!("X{byte}Y"),
                    3,
                    vec!["HTTP".to_owned(), "h".to_owned()],
                );
                selector.choose(&request(&server, &[]))
            };
            // When it is matched, Then a member of the class matches and another byte does not.
            assert_eq!(against(member)?, wanted, "[:{class}:] against {member:?}");
            assert_eq!(
                against(other)?,
                Selection::NoHandle,
                "[:{class}:] against {other:?}"
            );
        }
        let file = b"user@EXAMPLE.ORG service=HTTP\n".to_vec();
        let selector = K5Identity::from_bytes(file);
        let host_based = web("www.example.org", "EXAMPLE.ORG");
        let plain = Principal::new(
            "EXAMPLE.ORG",
            1,
            vec!["HTTP".to_owned(), "www.example.org".to_owned()],
        );
        assert_eq!(
            selector.choose(&request(&host_based, &[]))?,
            wanted,
            "host-based server"
        );
        assert_eq!(
            selector.choose(&request(&plain, &[]))?,
            Selection::NoHandle,
            "NT-PRINCIPAL server"
        );
        let nameless = Principal::new("EXAMPLE.ORG", 3, vec!["HTTP".to_owned()]);
        assert_eq!(
            selector.choose(&request(&nameless, &[]))?,
            Selection::NoHandle,
            "a host-based server needs a host (MIT `check_constraint`)"
        );
        Ok(())
    }

    /// `hostname` keeps the earlier of two equal matches and needs a realm
    /// that starts after a dot of the host.
    #[test]
    fn hostname_selector_tail_rules() -> Result<(), ProviderError> {
        let caches = [
            cache("first", "EXAMPLE.ORG"),
            cache("second", "EXAMPLE.ORG"),
        ];
        let selector = HostnameSelector::new();
        assert_eq!(
            selector.choose(&request(&web("www.example.org", ""), &caches))?,
            Selection::Cache(0),
            "earlier equal match"
        );
        assert_eq!(
            selector.choose(&request(&web("wwwexample.org", ""), &caches))?,
            Selection::NoHandle,
            "no dot before the realm"
        );
        Ok(())
    }

    /// Each interface displays as its name.
    #[test]
    fn interfaces_display_their_names() {
        for interface in [
            Interface::ClientPreauth,
            Interface::CacheSelector,
            Interface::StoreProvider,
        ] {
            assert_eq!(interface.to_string(), interface.name());
        }
    }

    /// A keytab type that resolves nothing.
    #[derive(Debug)]
    struct NoKeytabs;

    impl KeytabType for NoKeytabs {
        fn resolve(&self, _residual: &str) -> Result<Box<dyn KeyStore>, KeytabError> {
            Err(KeytabError::IdentityUnavailable)
        }
    }

    /// A store provider of the keytab type above under its own prefix.
    struct Store(String);

    impl StoreProvider for Store {
        fn id(&self) -> &str {
            &self.0
        }

        fn prefix(&self) -> &str {
            &self.0
        }

        fn keytab_type(&self) -> Option<&dyn KeytabType> {
            Some(&NoKeytabs)
        }
    }

    /// Exactly `MAX_EXTENSIONS` (32) store providers install; one more does
    /// not. The only installation of this test binary: the table is process-wide.
    #[test]
    fn store_installation_is_bounded() -> Result<(), Box<dyn Error>> {
        let mut registry = Registry::new();
        for index in 0_u8..32 {
            registry.register(Extension::StoreProvider(Arc::new(Store(format!(
                "laneb{index:02}"
            )))))?;
        }
        registry.install_stores()?;
        let mut more = Registry::new();
        more.register(Extension::StoreProvider(Arc::new(Store(
            "laneb32".to_owned(),
        ))))?;
        let failure = more
            .install_stores()
            .err()
            .ok_or("a 33rd store installed")?;
        assert!(
            matches!(
                failure,
                Failure::TooManyProviders {
                    interface: Interface::StoreProvider,
                    limit: 32
                }
            ),
            "{failure}"
        );
        Ok(())
    }

    /// Malformed selector output and selector failures stop the selection.
    #[test]
    fn malformed_selector_output_is_refused() -> Result<(), Box<dyn Error>> {
        let caches = [cache("alice", "EXAMPLE.ORG")];
        let config = Config::parse("")?;
        let server = web("www.example.org", "EXAMPLE.ORG");
        for answer in [
            Some(Selection::Cache(1)),
            Some(Selection::Principal(Box::new(Principal::new(
                "",
                1,
                vec!["x".to_owned()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                Vec::new(),
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                vec![String::new()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                vec!["ok".to_owned(), String::new()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                vec![String::new(), "ok".to_owned()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                vec!["a\nb".to_owned()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                vec!["ok".to_owned(), "a\nb".to_owned()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                vec!["a\nb".to_owned(), "ok".to_owned()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "a\nb",
                1,
                vec!["ok".to_owned()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R".repeat(1025),
                1,
                vec!["ok".to_owned()],
            )))),
            Some(Selection::Principal(Box::new(Principal::new(
                "R",
                1,
                vec!["ok".to_owned(), "c".repeat(1025)],
            )))),
        ] {
            let (mut registry, recorder) = observed()?;
            registry.register(selector("bad", answer.clone()))?;
            let failure = registry
                .select_cache(&config, &server, &caches)
                .err()
                .ok_or("malformed output accepted")?;
            assert!(
                refuses_output(&failure, Interface::CacheSelector, "bad"),
                "{failure}"
            );
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::CacheSelector, "bad", Some(Refusal::Malformed)),
                "events: {answer:?}"
            );
        }
        let (mut registry, recorder) = observed()?;
        registry.register(selector("broken", None))?;
        registry.register(selector("later", Some(Selection::Cache(0))))?;
        let failure = registry
            .select_cache(&config, &server, &caches)
            .err()
            .ok_or("failure ignored")?;
        assert!(
            matches!(
                &failure,
                Failure::CallFailed { interface: Interface::CacheSelector, id, source: _ }
                    if id == "broken"
            ),
            "{failure}"
        );
        assert_eq!(
            recorded(&recorder)?,
            consulted_then(Interface::CacheSelector, "broken", Some(Refusal::Failed)),
            "the failing selector stops the selection"
        );
        Ok(())
    }

    /// `[plugins] module = <id>:<path>` resolves registered ids of that interface only.
    #[test]
    fn plugin_module_resolves_registered_ids() -> Result<(), Box<dyn Error>> {
        let mut registry = Registry::with_builtins(None);
        registry.register(selector("mine", Some(Selection::NoHandle)))?;
        let accepted =
            "[plugins]\n ccselect = {\n module = mine:/never/load.so\n module* = realm:\n }\n";
        for mode in [ParseMode::Compatible, ParseMode::Strict] {
            drop(registry.parse_config(accepted, mode)?);
        }
        for text in [
            "[plugins]\n ccselect = {\n module = Mine:/never/load.so\n }\n",
            "[plugins]\n ccselect = {\n module = other:/never/load.so\n }\n",
            "[plugins]\n ccselect = {\n module = mine\n }\n",
            "[plugins]\n ccselect = {\n module = \"mine:/x\"\n }\n",
            "[plugins]\n hostrealm = {\n module = mine:/never/load.so\n }\n",
            "[plugins]\n CCSELECT = {\n module = mine:/never/load.so\n }\n",
            "[plugins]\n module = mine:/never/load.so\n",
            "[libdefaults]\n module = mine:/never/load.so\n",
            "[realms]\n R = {\n module = mine:/never/load.so\n }\n",
        ] {
            let failure = registry
                .parse_config(text, ParseMode::Compatible)
                .err()
                .ok_or("unregistered module accepted")?;
            assert!(
                matches!(
                    failure,
                    Failure::Config(ConfigError::UnsupportedDynamicModule)
                ),
                "{text}: {failure}"
            );
        }
        let plain = Config::parse(accepted)
            .err()
            .ok_or("registry-free parse resolved a module")?;
        assert!(
            matches!(plain, ConfigError::UnsupportedDynamicModule),
            "{plain}"
        );
        Ok(())
    }

    /// The profile directive takes the whole profile from a registered provider.
    #[test]
    fn profile_module_directive_uses_the_provider() -> Result<(), Box<dyn Error>> {
        let (registry, provider) = with_profile(Some(
            "[libdefaults]\n default_realm = SITE.ORG\n[plugins]\n ccselect = {\n disable = realm\n }\n",
        ))?;
        let config = registry.parse_config(
            "# site profile\nmodule site:/etc/site.db?x\n",
            ParseMode::Compatible,
        )?;
        assert_eq!(
            config.libdefaults.default_realm, "SITE.ORG",
            "provider profile"
        );
        assert_eq!(
            provider
                .seen
                .lock()
                .map_err(|_poisoned| "poisoned")?
                .as_slice(),
            ["/etc/site.db?x"],
            "residual handed over"
        );
        for text in [
            "module other:/etc/site.db\n",
            "module Site:/etc/site.db\n",
            "module site:/etc/site.db\n[libdefaults]\n default_realm = X\n",
            "[libdefaults]\nmodule site:/etc/site.db\n",
            "module site\n",
        ] {
            let failure = registry
                .parse_config(text, ParseMode::Compatible)
                .err()
                .ok_or("unresolved directive accepted")?;
            assert!(
                matches!(
                    failure,
                    Failure::Config(ConfigError::UnsupportedDynamicModule)
                ),
                "{text}: {failure}"
            );
        }
        assert!(
            matches!(
                Config::parse("module site:/etc/site.db\n"),
                Err(ConfigError::UnsupportedDynamicModule)
            ),
            "registry-free parse"
        );
        Ok(())
    }

    /// A provider's profile passes the parser's policy: no D2 selector, no
    /// nested module, no unbounded text, and its failure is typed.
    #[test]
    fn profile_provider_cannot_bypass_the_parser() -> Result<(), Box<dyn Error>> {
        for (text, rejected) in [
            ("[libdefaults]\n allow_weak_crypto = true\n", "weak crypto"),
            (
                "[libdefaults]\n default_tkt_enctypes = des-cbc-crc\n",
                "single DES",
            ),
            ("module site:/again\n", "nested module"),
            (
                "[plugins]\n ccselect = {\n module = x:/y\n }\n",
                "unknown module",
            ),
        ] {
            let (mut registry, _) = with_profile(Some(text))?;
            let recorder = watch(&mut registry)?;
            let failure = registry
                .parse_config("module site:r\n", ParseMode::Compatible)
                .err()
                .ok_or("provider bypassed the parser")?;
            assert!(
                matches!(failure, Failure::Config(_)),
                "{rejected}: {failure}"
            );
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::ProfileProvider, "site", Some(Refusal::Malformed)),
                "{rejected}: a refused profile is reported as malformed"
            );
        }
        let fitting = "#".repeat(MAX_INCLUDE_BYTES);
        let (mut at_bound, _) = with_profile(Some(&fitting))?;
        let bound_recorder = watch(&mut at_bound)?;
        assert!(
            at_bound
                .parse_config("module site:r\n", ParseMode::Compatible)
                .is_ok(),
            "a profile at the bound is accepted"
        );
        assert_eq!(
            recorded(&bound_recorder)?,
            consulted_then(Interface::ProfileProvider, "site", None),
            "a profile at the bound is chosen"
        );
        let huge = "#".repeat(MAX_INCLUDE_BYTES.saturating_add(1));
        let (mut registry, _) = with_profile(Some(&huge))?;
        let huge_recorder = watch(&mut registry)?;
        let failure = registry
            .parse_config("module site:r\n", ParseMode::Compatible)
            .err()
            .ok_or("oversized profile accepted")?;
        assert!(
            matches!(
                &failure,
                Failure::OutputTooLarge {
                    interface: Interface::ProfileProvider,
                    id,
                    limit: MAX_INCLUDE_BYTES
                } if id == "site"
            ),
            "{failure}"
        );
        assert_eq!(
            recorded(&huge_recorder)?,
            consulted_then(Interface::ProfileProvider, "site", Some(Refusal::TooLarge)),
            "an oversized profile is reported as too large"
        );
        let (mut failing, _) = with_profile(None)?;
        let failing_recorder = watch(&mut failing)?;
        let provider_failure = failing
            .parse_config("module site:r\n", ParseMode::Compatible)
            .err()
            .ok_or("provider failure ignored")?;
        assert!(
            matches!(
                provider_failure,
                Failure::CallFailed {
                    interface: Interface::ProfileProvider,
                    id: _,
                    source: _,
                }
            ),
            "{provider_failure}"
        );
        assert_eq!(
            recorded(&failing_recorder)?,
            consulted_then(Interface::ProfileProvider, "site", Some(Refusal::Failed)),
            "a failing provider is reported as failed"
        );
        let any: Any = Any::Extensions(provider_failure);
        assert!(any.to_string().starts_with("extension error"), "{any}");
        Ok(())
    }

    /// The directive's own text obeys the parser's source bound before any
    /// provider is consulted, whatever the provider would answer.
    #[test]
    fn oversized_profile_directive_never_reaches_the_provider() -> Result<(), Box<dyn Error>> {
        // Given a provider that would answer a tiny valid profile, and observers.
        let (mut registry, provider) = with_profile(Some("# tiny\n"))?;
        let recorder = Arc::new(Recorder::default());
        registry.register(Extension::LibraryObserver(Arc::<Recorder>::clone(
            &recorder,
        )))?;
        let prefix = "module site:";
        let fitting = format!(
            "{prefix}{}",
            "r".repeat(MAX_INCLUDE_BYTES.saturating_sub(prefix.len()))
        );
        // When the directive is exactly at the bound, and then one byte over.
        let accepted = registry.parse_config(&fitting, ParseMode::Compatible);
        let seen_at_bound = provider.seen.lock().map_err(|_poisoned| "poisoned")?.len();
        let oversized = format!("{fitting}r");
        let failure = registry
            .parse_config(&oversized, ParseMode::Compatible)
            .err()
            .ok_or("oversized directive accepted")?;
        // Then the bound is inclusive, and the larger text fails before any provider call.
        assert!(accepted.is_ok(), "text at the bound is accepted");
        assert_eq!(
            seen_at_bound, 1,
            "the fitting directive reaches the provider"
        );
        assert!(
            matches!(
                failure,
                Failure::Config(ConfigError::IncludeTooLarge { bytes, limit })
                    if bytes == oversized.len() && limit == MAX_INCLUDE_BYTES
            ),
            "{failure}"
        );
        assert_eq!(
            provider.seen.lock().map_err(|_poisoned| "poisoned")?.len(),
            1,
            "no provider call for the oversized directive"
        );
        let events = recorder
            .events
            .lock()
            .map_err(|_poisoned| "poisoned")?
            .len();
        assert_eq!(
            events, 2,
            "only the fitting directive was consulted and chosen"
        );
        Ok(())
    }

    /// Host-realm outputs are validated: a name is bounded and holds no control character, a
    /// list is bounded, and one bad entry refuses the whole list.
    #[test]
    fn provider_outputs_are_validated() -> Result<(), Box<dyn Error>> {
        let config = Config::parse("")?;
        let mut rows = vec![
            (vec!["EXAMPLE.ORG".to_owned()], Verdict::Accepted),
            (Vec::new(), Verdict::Malformed),
            (vec![String::new()], Verdict::Malformed),
            (vec!["a".repeat(1024)], Verdict::Accepted),
            (vec!["a".repeat(1025)], Verdict::Malformed),
            (vec!["\u{e9}".repeat(512)], Verdict::Accepted),
            (vec!["\u{e9}".repeat(513)], Verdict::Malformed),
            (vec!["R".to_owned(); 32], Verdict::Accepted),
            (vec!["R".to_owned(); 33], Verdict::TooLarge),
            (
                vec!["R".to_owned(), "a\u{7}b".to_owned()],
                Verdict::Malformed,
            ),
            (
                vec!["a\u{7}b".to_owned(), "R".to_owned()],
                Verdict::Malformed,
            ),
        ];
        // Every control character is refused, every other character is kept, at each position.
        for ch in probes() {
            let verdict = if ch.is_control() {
                Verdict::Malformed
            } else {
                Verdict::Accepted
            };
            rows.extend(at_each_position(ch).map(|realm| (vec![realm], verdict)));
        }
        for (answer, verdict) in rows {
            let (mut registry, recorder) = observed()?;
            registry.register(Extension::HostRealm(Arc::new(Realms(Some(answer.clone())))))?;
            let result = registry.realms(&config, &RealmQuery::Host("h.example.org"));
            check_verdict(
                result,
                verdict,
                &Some(answer.clone()),
                (Interface::HostRealm, "fixed"),
                &format!("{answer:?}"),
            )?;
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::HostRealm, "fixed", verdict.refusal()),
                "events: {answer:?}"
            );
        }
        let (mut registry, recorder) = observed()?;
        registry.register(Extension::HostRealm(Arc::new(FailingRealms)))?;
        let failure = registry
            .realms(&config, &RealmQuery::Host("h.example.org"))
            .err()
            .ok_or("failure ignored")?;
        assert!(
            matches!(
                &failure,
                Failure::CallFailed { interface: Interface::HostRealm, id, source: _ }
                    if id == "failing"
            ),
            "{failure}"
        );
        assert_eq!(
            recorded(&recorder)?,
            consulted_then(Interface::HostRealm, "failing", Some(Refusal::Failed)),
            "a failing mapper is reported as failed"
        );
        Ok(())
    }

    /// A locator's addresses are validated: the port, and the host as a valid name that holds no
    /// white space and no path separator; the list is bounded and one bad address refuses it.
    #[test]
    fn locator_outputs_are_validated() -> Result<(), Box<dyn Error>> {
        let request = LocateRequest::new("R", LocateService::Kdc, LocateTransport::Tcp);
        let single = |host: String, port: u16| vec![ServerAddress::new(host, port)];
        let good = ServerAddress::new("kdc.example.org", 88);
        let mut rows = vec![
            (single("kdc.example.org".to_owned(), 88), Verdict::Accepted),
            (single("kdc.example.org".to_owned(), 1), Verdict::Accepted),
            (
                single("kdc.example.org".to_owned(), u16::MAX),
                Verdict::Accepted,
            ),
            (single("k".to_owned(), 88), Verdict::Accepted),
            (single("k".repeat(1024), 88), Verdict::Accepted),
            (single("\u{e9}".repeat(512), 88), Verdict::Accepted),
            (single("\u{e9}".repeat(513), 88), Verdict::Malformed),
            (single("kdc.example.org".to_owned(), 0), Verdict::Malformed),
            (single(String::new(), 88), Verdict::Malformed),
            (single("k".repeat(1025), 88), Verdict::Malformed),
            (Vec::new(), Verdict::Malformed),
            (vec![good.clone(); 32], Verdict::Accepted),
            (vec![good.clone(); 33], Verdict::TooLarge),
        ];
        for bad in [
            ServerAddress::new("a\u{7}b", 88),
            ServerAddress::new("a b", 88),
            ServerAddress::new("a/b", 88),
            ServerAddress::new("kdc.example.org", 0),
        ] {
            rows.push((vec![good.clone(), bad.clone()], Verdict::Malformed));
            rows.push((vec![bad, good.clone()], Verdict::Malformed));
        }
        // Every control and white-space character and the path separator is refused, every other
        // character is kept, at each position.
        for ch in probes() {
            let verdict = if ch.is_control() || ch.is_whitespace() || ch == '/' {
                Verdict::Malformed
            } else {
                Verdict::Accepted
            };
            rows.extend(at_each_position(ch).map(|host| (single(host, 88), verdict)));
        }
        for (addresses, verdict) in rows {
            let (mut registry, recorder) = observed()?;
            registry.register(Extension::ServerLocator(Arc::new(Locator(
                addresses.clone(),
            ))))?;
            let located = registry.locate(&request);
            check_verdict(
                located,
                verdict,
                &Some(addresses.clone()),
                (Interface::ServerLocator, "fixed"),
                &format!("{addresses:?}"),
            )?;
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::ServerLocator, "fixed", verdict.refusal()),
                "events: {addresses:?}"
            );
        }
        let (mut registry, recorder) = observed()?;
        registry.register(Extension::ServerLocator(Arc::new(FailingLocator)))?;
        let failure = registry.locate(&request).err().ok_or("failure ignored")?;
        assert!(
            matches!(
                &failure,
                Failure::CallFailed { interface: Interface::ServerLocator, id, source: _ }
                    if id == "failing"
            ),
            "{failure}"
        );
        assert_eq!(
            recorded(&recorder)?,
            consulted_then(Interface::ServerLocator, "failing", Some(Refusal::Failed)),
            "a failing locator is reported as failed"
        );
        Ok(())
    }

    /// A local name a mapper returns is a valid name that holds no path separator.
    #[test]
    fn local_name_outputs_are_validated() -> Result<(), Box<dyn Error>> {
        let config = Config::parse("")?;
        let principal = Principal::new("R", 1, vec!["bob".to_owned()]);
        let mut rows = vec![
            ("bob".to_owned(), Verdict::Accepted),
            ("a".to_owned(), Verdict::Accepted),
            ("a".repeat(1024), Verdict::Accepted),
            ("\u{e9}".repeat(513), Verdict::Malformed),
            ("../root".to_owned(), Verdict::Malformed),
            (String::new(), Verdict::Malformed),
            ("a".repeat(1025), Verdict::Malformed),
        ];
        // Every control character and the path separator is refused, every other character
        // (white space included) is kept, at each position.
        for ch in probes() {
            let verdict = if ch.is_control() || ch == '/' {
                Verdict::Malformed
            } else {
                Verdict::Accepted
            };
            rows.extend(at_each_position(ch).map(|name| (name, verdict)));
        }
        for (name, verdict) in rows {
            let (mut registry, recorder) = observed()?;
            registry.register(Extension::LocalAuth(Arc::new(Local {
                id: "map",
                decision: Decision::Pass,
                name: Some(name.clone()),
            })))?;
            let answer = registry.local_name(&config, &principal);
            check_verdict(
                answer,
                verdict,
                &Some(name.clone()),
                (Interface::LocalAuth, "map"),
                &format!("name {name:?}"),
            )?;
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::LocalAuth, "map", verdict.refusal()),
                "events: name {name:?}"
            );
        }
        let (mut registry, recorder) = observed()?;
        registry.register(Extension::LocalAuth(Arc::new(Failing)))?;
        let failure = registry
            .local_name(&config, &principal)
            .err()
            .ok_or("failure ignored")?;
        assert!(
            matches!(
                &failure,
                Failure::CallFailed { interface: Interface::LocalAuth, id, source: _ }
                    if id == "failing"
            ),
            "{failure}"
        );
        assert_eq!(
            recorded(&recorder)?,
            consulted_then(Interface::LocalAuth, "failing", Some(Refusal::Failed)),
            "a failing mapper is reported as failed"
        );
        Ok(())
    }

    /// A principal a selector names has at most `MAX_NAMES` components: 32 are selected, 33 refused.
    #[test]
    fn selector_principal_components_are_bounded() -> Result<(), Box<dyn Error>> {
        let config = Config::parse("")?;
        let caches = [cache("alice", "EXAMPLE.ORG")];
        let server = web("www.example.org", "EXAMPLE.ORG");
        for (components, ok) in [(32_usize, true), (33, false)] {
            let wanted = Principal::new("R", 1, vec!["c".to_owned(); components]);
            let mut selecting = Registry::new();
            selecting.register(selector(
                "bound",
                Some(Selection::Principal(Box::new(wanted.clone()))),
            ))?;
            let selected = selecting.select_cache(&config, &server, &caches);
            assert_eq!(
                selected.ok(),
                ok.then_some(Selection::Principal(Box::new(wanted))),
                "{components} components"
            );
        }
        Ok(())
    }

    /// Any denial or failure denies; at least one authorizer must allow.
    #[test]
    fn local_authorization_denial_wins() -> Result<(), Box<dyn Error>> {
        let config = Config::parse("")?;
        let principal = Principal::new("R", 1, vec!["bob".to_owned()]);
        for (decisions, expected) in [
            (vec![Decision::Allow], true),
            (vec![Decision::Pass], false),
            (vec![], false),
            (vec![Decision::Allow, Decision::Deny], false),
            (vec![Decision::Deny, Decision::Allow], false),
            (vec![Decision::Pass, Decision::Allow], true),
        ] {
            let mut registry = Registry::new();
            for (index, decision) in decisions.iter().enumerate() {
                registry.register(Extension::LocalAuth(Arc::new(Local {
                    id: ["a", "b"].get(index).copied().unwrap_or("c"),
                    decision: *decision,
                    name: None,
                })))?;
            }
            assert_eq!(
                registry.authorize_local(&config, &principal, "bob"),
                expected,
                "{decisions:?}"
            );
        }
        let (mut registry, recorder) = observed()?;
        registry.register(Extension::LocalAuth(Arc::new(Local {
            id: "allow",
            decision: Decision::Allow,
            name: None,
        })))?;
        registry.register(Extension::LocalAuth(Arc::new(Failing)))?;
        assert!(
            !registry.authorize_local(&config, &principal, "bob"),
            "failure denies"
        );
        let mut expected = consulted_then(Interface::LocalAuth, "allow", None);
        expected.extend(consulted_then(
            Interface::LocalAuth,
            "failing",
            Some(Refusal::Failed),
        ));
        assert_eq!(
            recorded(&recorder)?,
            expected,
            "the failure is reported as failed"
        );
        let disabled = Config::parse("[plugins]\n localauth = {\n disable = failing\n }\n")?;
        assert!(
            registry.authorize_local(&disabled, &principal, "bob"),
            "disabled authorizer"
        );
        Ok(())
    }

    /// Mechanisms cannot take a built-in or registered object identifier.
    #[test]
    fn gss_mechanism_registration_rules() -> Result<(), Box<dyn Error>> {
        let mut registry = Registry::new();
        let own = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0x80, 0x01];
        registry.register(Extension::GssMechanism(Arc::new(Mechanism(
            "own",
            own.to_vec(),
        ))))?;
        assert!(registry.gss_mechanism(&own).is_some(), "lookup by OID");
        for (id, oid) in reserved_mechanisms().into_iter().chain([
            ("again", own.to_vec()),
            ("empty", Vec::new()),
            ("lead", vec![0x80, 0x01]),
            ("padded", vec![0x2b, 0x80, 0x01]),
            ("open", vec![0x2b, 0x86]),
            ("unterminated", vec![0x2b, 0x81, 0x80]),
            ("long", vec![0x01; 65]),
        ]) {
            let failure = registry
                .register(Extension::GssMechanism(Arc::new(Mechanism(id, oid))))
                .err()
                .ok_or("mechanism accepted")?;
            assert!(
                refuses_registration(&failure, Interface::GssMechanism, id),
                "{id}: {failure}"
            );
        }
        let failure = Registry::new()
            .register(Extension::GssMechanism(Arc::new(Mechanism(
                "a b",
                vec![0x2b],
            ))))
            .err()
            .ok_or("mechanism id accepted")?;
        assert!(
            matches!(
                &failure,
                Failure::InvalidId { interface: Interface::GssMechanism, id } if id == "a b"
            ),
            "{failure}"
        );
        let mut several = Registry::new();
        let taken = [vec![0x2b_u8, 0x01], vec![0x2b, 0x02], vec![0x2b, 0x03]];
        for (id, oid) in ["a", "b", "c"].into_iter().zip(&taken) {
            several.register(Extension::GssMechanism(Arc::new(Mechanism(
                id,
                oid.clone(),
            ))))?;
        }
        for oid in &taken {
            let refusal = several
                .register(Extension::GssMechanism(Arc::new(Mechanism(
                    "again",
                    oid.clone(),
                ))))
                .err()
                .ok_or("taken identifier accepted")?;
            assert!(
                refuses_registration(&refusal, Interface::GssMechanism, "again"),
                "{oid:?}: {refusal}"
            );
        }
        let mut widest = Registry::new();
        widest.register(Extension::GssMechanism(Arc::new(Mechanism(
            "wide",
            vec![0x01; 64],
        ))))?;
        assert!(
            widest.gss_mechanism(&[0x01_u8; 64]).is_some(),
            "an identifier of 64 bytes is accepted"
        );
        Ok(())
    }

    /// Identifiers that nest are different identifiers: a zero arc, a child of a built-in
    /// identifier and a prefix of a taken one register, in either order.
    #[test]
    fn gss_mechanism_identifiers_may_nest() -> Result<(), Box<dyn Error>> {
        // A zero arc is valid minimal DER, and an identifier that extends a reserved one is a
        // different identifier: MIT's user-to-user mechanism 1.2.840.113554.1.2.2.3 is the child
        // of the Kerberos one. Only the exact built-in identifiers are reserved.
        let children = reserved_mechanisms().into_iter().map(|(name, mut oid)| {
            oid.push(0x03);
            (name, oid)
        });
        for (id, oid) in iter::once(("zero", vec![0x2b_u8, 0x00])).chain(children) {
            let mut fresh = Registry::new();
            fresh.register(Extension::GssMechanism(Arc::new(Mechanism(
                id,
                oid.clone(),
            ))))?;
            assert!(fresh.gss_mechanism(&oid).is_some(), "{id} accepted");
        }
        // An identifier that is a prefix of a taken one, or extends it, registers in either order.
        let one = vec![0x2b_u8];
        let seven = vec![0x2b_u8, 0x7f];
        let deep = vec![0x2b_u8, 0x06, 0x01];
        for pair in [
            [("one", &one), ("seven", &seven)],
            [("seven", &seven), ("one", &one)],
            [("one", &one), ("deep", &deep)],
            [("deep", &deep), ("one", &one)],
        ] {
            let mut shortest = Registry::new();
            for (id, oid) in pair {
                shortest.register(Extension::GssMechanism(Arc::new(Mechanism(
                    id,
                    oid.clone(),
                ))))?;
                assert!(shortest.gss_mechanism(oid).is_some(), "{id} accepted");
            }
        }
        Ok(())
    }

    /// A provider that has no answer is reported as declined, and a denial is a chosen outcome.
    #[test]
    fn declined_and_denied_outcomes_are_reported() -> Result<(), Box<dyn Error>> {
        let config = Config::parse("")?;
        let principal = Principal::new("R", 1, vec!["bob".to_owned()]);
        let request = LocateRequest::new("R", LocateService::Kdc, LocateTransport::Tcp);
        let caches = [cache("alice", "EXAMPLE.ORG")];
        let server = web("www.example.org", "EXAMPLE.ORG");
        let (mut registry, recorder) = observed()?;
        registry.register(Extension::HostRealm(Blank::numbered("blank", 0)))?;
        registry.register(Extension::ServerLocator(Blank::numbered("blank", 0)))?;
        registry.register(Extension::LocalAuth(Blank::numbered("blank", 0)))?;
        registry.register(Extension::CacheSelector(Blank::numbered("blank", 0)))?;
        assert_eq!(
            registry.realms(&config, &RealmQuery::Host("h.example.org"))?,
            None,
            "realms"
        );
        assert_eq!(registry.locate(&request)?, None, "locate");
        assert_eq!(
            registry.local_name(&config, &principal)?,
            None,
            "local name"
        );
        assert!(
            !registry.authorize_local(&config, &principal, "bob"),
            "a pass allows nothing"
        );
        assert_eq!(
            registry.select_cache(&config, &server, &caches)?,
            Selection::NoHandle,
            "selection"
        );
        let expected: Vec<String> = [
            Interface::HostRealm,
            Interface::ServerLocator,
            Interface::LocalAuth,
            Interface::LocalAuth,
            Interface::CacheSelector,
        ]
        .into_iter()
        .flat_map(|interface| consulted_declined(interface, "blank"))
        .collect();
        assert_eq!(recorded(&recorder)?, expected, "declined events");
        let (mut denying, denial_events) = observed()?;
        denying.register(Extension::LocalAuth(Arc::new(Local {
            id: "deny",
            decision: Decision::Deny,
            name: None,
        })))?;
        assert!(
            !denying.authorize_local(&config, &principal, "bob"),
            "a denial denies"
        );
        assert_eq!(
            recorded(&denial_events)?,
            consulted_then(Interface::LocalAuth, "deny", None),
            "a denial is chosen"
        );
        Ok(())
    }

    /// A provider that declines passes the question on; the first provider with an answer ends
    /// the consultation: the ones behind it are not asked.
    #[test]
    fn first_answer_ends_the_consultation() -> Result<(), Box<dyn Error>> {
        let config = Config::parse("")?;
        let principal = Principal::new("R", 1, vec!["bob".to_owned()]);
        let request = LocateRequest::new("R", LocateService::Kdc, LocateTransport::Tcp);
        let (mut registry, recorder) = observed()?;
        let answer = vec![ServerAddress::new("kdc.example.org", 88)];
        registry.register(Extension::HostRealm(Blank::numbered("blank", 0)))?;
        registry.register(Extension::HostRealm(Arc::new(Realms(Some(vec![
            "FIRST.ORG".to_owned(),
        ])))))?;
        registry.register(Extension::HostRealm(Arc::new(FailingRealms)))?;
        registry.register(Extension::ServerLocator(Blank::numbered("blank", 0)))?;
        registry.register(Extension::ServerLocator(Arc::new(Locator(answer.clone()))))?;
        registry.register(Extension::ServerLocator(Arc::new(FailingLocator)))?;
        registry.register(Extension::LocalAuth(Blank::numbered("blank", 0)))?;
        registry.register(Extension::LocalAuth(Arc::new(Local {
            id: "map",
            decision: Decision::Pass,
            name: Some("bob".to_owned()),
        })))?;
        registry.register(Extension::LocalAuth(Arc::new(Failing)))?;
        assert_eq!(
            registry.realms(&config, &RealmQuery::Host("h.example.org"))?,
            Some(vec!["FIRST.ORG".to_owned()]),
            "realms"
        );
        assert_eq!(registry.locate(&request)?, Some(answer), "locate");
        assert_eq!(
            registry.local_name(&config, &principal)?,
            Some("bob".to_owned()),
            "local name"
        );
        let expected: Vec<String> = [
            (Interface::HostRealm, "fixed"),
            (Interface::ServerLocator, "fixed"),
            (Interface::LocalAuth, "map"),
        ]
        .into_iter()
        .flat_map(|(interface, id)| {
            let mut events = consulted_declined(interface, "blank");
            events.extend(consulted_then(interface, id, None));
            events
        })
        .collect();
        assert_eq!(
            recorded(&recorder)?,
            expected,
            "the decliner passed the question on and only the first answer was asked"
        );
        Ok(())
    }

    /// Observers see interface names, ids and static reasons only.
    #[test]
    fn observers_receive_redacted_events() -> Result<(), Box<dyn Error>> {
        let recorder = Arc::new(Recorder::default());
        let mut registry = Registry::with_builtins(Some(K5Identity::from_bytes(
            b"secret-user@EXAMPLE.ORG\n".to_vec(),
        )));
        registry.register(Extension::LibraryObserver(Arc::<Recorder>::clone(
            &recorder,
        )))?;
        registry.register(selector("bad", Some(Selection::Cache(9))))?;
        let config = Config::parse("[plugins]\n ccselect = {\n disable = realm\n }\n")?;
        let caches = [cache("other", "ELSEWHERE.ORG")];
        let server = web("host.example.org", "EXAMPLE.ORG");
        let selected = registry.select_cache(&config, &server, &caches)?;
        assert_eq!(
            selected,
            Selection::Principal(Box::new(Principal::new(
                "EXAMPLE.ORG",
                1,
                vec!["secret-user".to_owned()]
            ))),
            "k5identity answered"
        );
        let events = recorder
            .events
            .lock()
            .map_err(|_poisoned| "poisoned")?
            .clone();
        let expected = [
            Event::Consulted {
                interface: Interface::CacheSelector,
                id: "k5identity",
            },
            Event::Chosen {
                interface: Interface::CacheSelector,
                id: "k5identity",
            },
        ]
        .map(|event| format!("{event:?}"));
        assert_eq!(events, expected, "event sequence");
        assert!(
            events
                .iter()
                .all(|event| !event.contains("secret") && !event.contains("EXAMPLE")),
            "{events:?}"
        );
        Ok(())
    }

    /// A host-realm mapper with a fixed answer.
    struct Realms(Option<Vec<String>>);

    impl HostRealm for Realms {
        fn id(&self) -> &'static str {
            "fixed"
        }

        fn realms(&self, _query: &RealmQuery<'_>) -> Result<Option<Vec<String>>, ProviderError> {
            Ok(self.0.clone())
        }
    }

    /// A host-realm mapper that always fails.
    struct FailingRealms;

    impl HostRealm for FailingRealms {
        fn id(&self) -> &'static str {
            "failing"
        }

        fn realms(&self, _query: &RealmQuery<'_>) -> Result<Option<Vec<String>>, ProviderError> {
            Err("mapper unavailable".into())
        }
    }

    /// A locator that always fails.
    struct FailingLocator;

    impl ServerLocator for FailingLocator {
        fn id(&self) -> &'static str {
            "failing"
        }

        fn locate(
            &self,
            _request: &LocateRequest<'_>,
        ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
            Err("locator unavailable".into())
        }
    }

    /// A locator with a fixed answer.
    struct Locator(Vec<ServerAddress>);

    impl ServerLocator for Locator {
        fn id(&self) -> &'static str {
            "fixed"
        }

        fn locate(
            &self,
            _request: &LocateRequest<'_>,
        ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
            Ok(Some(self.0.clone()))
        }
    }

    /// A local authorizer with a fixed decision and name.
    struct Local {
        /// Its id.
        id: &'static str,
        /// Its decision.
        decision: Decision,
        /// Its local name.
        name: Option<String>,
    }

    impl LocalAuth for Local {
        fn id(&self) -> &str {
            self.id
        }

        fn userok(
            &self,
            _principal: &Principal,
            _local_name: &str,
        ) -> Result<Decision, ProviderError> {
            Ok(self.decision)
        }

        fn local_name(&self, _principal: &Principal) -> Result<Option<String>, ProviderError> {
            Ok(self.name.clone())
        }
    }

    /// A local authorizer that always fails.
    struct Failing;

    impl LocalAuth for Failing {
        fn id(&self) -> &'static str {
            "failing"
        }

        fn userok(
            &self,
            _principal: &Principal,
            _local_name: &str,
        ) -> Result<Decision, ProviderError> {
            Err("directory unavailable".into())
        }

        fn local_name(&self, _principal: &Principal) -> Result<Option<String>, ProviderError> {
            Err("directory unavailable".into())
        }
    }

    /// Builds a registration from an id and an index that makes its identifier and prefix unique.
    type Maker = fn(&str, u8) -> Extension;

    /// A provider of any interface that answers nothing, under a chosen id.
    struct Blank {
        /// Its id.
        id: String,
        /// Its object identifier, when it is a mechanism: unique per `index`.
        oid: Vec<u8>,
        /// Its name prefix, when it is a store provider: unique per `index`.
        prefix: String,
    }

    impl Blank {
        /// The provider `id`, numbered `index` (below 0x80) so that its identifier and prefix
        /// differ from every other index.
        fn numbered(id: &str, index: u8) -> Arc<Self> {
            Arc::new(Self {
                id: id.to_owned(),
                oid: vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0x80, index],
                prefix: format!("pf{index:02}"),
            })
        }
    }

    impl CacheSelector for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn choose(&self, _request: &SelectionRequest<'_>) -> Result<Selection, ProviderError> {
            Ok(Selection::NoHandle)
        }
    }

    impl HostRealm for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn realms(&self, _query: &RealmQuery<'_>) -> Result<Option<Vec<String>>, ProviderError> {
            Ok(None)
        }
    }

    impl LocalAuth for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn userok(
            &self,
            _principal: &Principal,
            _local_name: &str,
        ) -> Result<Decision, ProviderError> {
            Ok(Decision::Pass)
        }

        fn local_name(&self, _principal: &Principal) -> Result<Option<String>, ProviderError> {
            Ok(None)
        }
    }

    impl ProfileProvider for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn profile(&self, _residual: &str) -> Result<String, ProviderError> {
            Ok(String::new())
        }
    }

    impl ServerLocator for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn locate(
            &self,
            _request: &LocateRequest<'_>,
        ) -> Result<Option<Vec<ServerAddress>>, ProviderError> {
            Ok(None)
        }
    }

    impl GssMechanism for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn oid(&self) -> &[u8] {
            &self.oid
        }
    }

    impl LibraryObserver for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn observe(&self, _event: &Event<'_>) {}
    }

    impl StoreProvider for Blank {
        fn id(&self) -> &str {
            &self.id
        }

        fn prefix(&self) -> &str {
            &self.prefix
        }

        fn keytab_type(&self) -> Option<&dyn KeytabType> {
            Some(&NoKeytabs)
        }
    }

    /// The registration refusals of `interface` name it.
    ///
    /// `InvalidId` and `DuplicateId` carry the interface and the id, `TooManyProviders` the
    /// interface and the bound of 32. `make` builds a registration from an id and an index that
    /// makes its identifier and prefix unique.
    fn registration_names_the_interface(
        interface: Interface,
        make: &dyn Fn(&str, u8) -> Extension,
    ) -> Result<(), Box<dyn Error>> {
        let long = "x".repeat(65);
        let mut registry = Registry::new();
        for id in ["", "a b", "a:b", "a/b", long.as_str()] {
            let failure = registry
                .register(make(id, 0))
                .err()
                .ok_or("invalid id accepted")?;
            assert!(
                matches!(
                    &failure,
                    Failure::InvalidId { interface: found, id: refused }
                        if *found == interface && refused == id
                ),
                "{interface} {id:?}: {failure}"
            );
        }
        for (index, id) in ["first", "middle", "last"].into_iter().enumerate() {
            registry.register(make(id, u8::try_from(index)?.saturating_add(1)))?;
        }
        for id in ["last", "first", "middle"] {
            let failure = registry
                .register(make(id, 9))
                .err()
                .ok_or("duplicate accepted")?;
            assert!(
                matches!(
                    &failure,
                    Failure::DuplicateId { interface: found, id: refused }
                        if *found == interface && refused == id
                ),
                "{interface} {id}: {failure}"
            );
        }
        let mut full = Registry::new();
        for index in 0_u8..32 {
            full.register(make(&format!("p{index}"), index))?;
        }
        let failure = full
            .register(make("p32", 32))
            .err()
            .ok_or("bound ignored")?;
        assert!(
            matches!(
                &failure,
                Failure::TooManyProviders { interface: found, limit: 32 } if *found == interface
            ),
            "{interface}: {failure}"
        );
        Ok(())
    }

    /// Every registration refusal names the interface of the provider, for each interface
    /// but the preauthentication one (in its own module).
    #[test]
    fn registration_errors_name_the_interface() -> Result<(), Box<dyn Error>> {
        let makers: [(Interface, Maker); 8] = [
            (Interface::CacheSelector, |id, index| {
                Extension::CacheSelector(Blank::numbered(id, index))
            }),
            (Interface::HostRealm, |id, index| {
                Extension::HostRealm(Blank::numbered(id, index))
            }),
            (Interface::LocalAuth, |id, index| {
                Extension::LocalAuth(Blank::numbered(id, index))
            }),
            (Interface::ProfileProvider, |id, index| {
                Extension::ProfileProvider(Blank::numbered(id, index))
            }),
            (Interface::ServerLocator, |id, index| {
                Extension::ServerLocator(Blank::numbered(id, index))
            }),
            (Interface::GssMechanism, |id, index| {
                Extension::GssMechanism(Blank::numbered(id, index))
            }),
            (Interface::LibraryObserver, |id, index| {
                Extension::LibraryObserver(Blank::numbered(id, index))
            }),
            (Interface::StoreProvider, |id, index| {
                Extension::StoreProvider(Blank::numbered(id, index))
            }),
        ];
        for (interface, make) in makers {
            registration_names_the_interface(interface, &make)?;
        }
        Ok(())
    }

    /// The object identifiers of the built-in mechanisms, by name.
    fn reserved_mechanisms() -> [(&'static str, Vec<u8>); 5] {
        [
            (
                "krb5",
                vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02],
            ),
            ("spnego", vec![0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]),
            (
                "msalias",
                vec![0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02],
            ),
            ("iakerb", vec![0x2b, 0x06, 0x01, 0x05, 0x02, 0x05]),
            (
                "negoex",
                vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e],
            ),
        ]
    }

    /// A mechanism with a fixed object identifier.
    struct Mechanism(&'static str, Vec<u8>);

    impl GssMechanism for Mechanism {
        fn id(&self) -> &str {
            self.0
        }

        fn oid(&self) -> &[u8] {
            &self.1
        }
    }

    /// Client preauthentication sessions (MIT `clpreauth`).
    #[cfg(feature = "messages")]
    mod preauth {
        use core::error::Error;

        use rasn::der;
        use rasn_kerberos::{EncryptedData, PaData};
        use rskrb5_ng::{
            config::Config,
            crypto::CryptoPolicy,
            error::{Extensions as Failure, Policy},
            extensions::{
                ClientPreauth, Event, Extension, Interface, MAX_PADATA_BYTES, MAX_PADATA_OUTPUTS,
                MAX_PREAUTH_ROUNDS, PreauthInput, PreauthState, ProviderError, Refusal, Registry,
            },
        };

        use super::{
            Arc, Recorder, Verdict, consulted_then, observed, recorded, refuses_output,
            refuses_registration, registration_names_the_interface,
        };

        /// A mechanism whose rounds answer with `answer(round, calls)`.
        struct Mechanism {
            /// Its id.
            id: &'static str,
            /// Its PA types.
            types: Vec<i32>,
            /// The PA-DATA of each answer: type and value.
            answer: Vec<(i32, Vec<u8>)>,
        }

        /// One exchange's state: how often it was asked.
        struct Calls {
            /// The answer template.
            answer: Vec<(i32, Vec<u8>)>,
            /// Calls in this exchange.
            calls: u8,
        }

        impl PreauthState for Calls {
            fn process(&mut self, input: &PreauthInput<'_>) -> Result<Vec<PaData>, ProviderError> {
                self.calls = self.calls.saturating_add(1);
                if input.pa_type == 150_i32 {
                    return Err("mechanism failed".into());
                }
                Ok(self
                    .answer
                    .iter()
                    .map(|(pa_type, value)| {
                        let mut bytes = value.clone();
                        if bytes.is_empty() {
                            bytes.push(self.calls);
                        }
                        PaData {
                            r#type: *pa_type,
                            value: bytes.into(),
                        }
                    })
                    .collect())
            }
        }

        impl ClientPreauth for Mechanism {
            fn id(&self) -> &str {
                self.id
            }

            fn pa_types(&self) -> &[i32] {
                &self.types
            }

            fn start(&self) -> Box<dyn PreauthState> {
                Box::new(Calls {
                    answer: self.answer.clone(),
                    calls: 0,
                })
            }
        }

        /// A mechanism registration.
        fn mechanism(id: &'static str, types: &[i32], answer: Vec<(i32, Vec<u8>)>) -> Extension {
            Extension::ClientPreauth(Arc::new(Mechanism {
                id,
                types: types.to_vec(),
                answer,
            }))
        }

        /// A mechanism of PA type 133 that answers nothing, under a chosen id.
        struct Named(String);

        impl ClientPreauth for Named {
            fn id(&self) -> &str {
                &self.0
            }

            fn pa_types(&self) -> &[i32] {
                &[133_i32]
            }

            fn start(&self) -> Box<dyn PreauthState> {
                Box::new(Calls {
                    answer: Vec::new(),
                    calls: 0,
                })
            }
        }

        /// The registration refusals of a preauthentication mechanism name its interface.
        #[test]
        fn registration_errors_name_client_preauth() -> Result<(), Box<dyn Error>> {
            registration_names_the_interface(Interface::ClientPreauth, &|id, _index| {
                Extension::ClientPreauth(Arc::new(Named(id.to_owned())))
            })
        }

        /// A PA-ENC-TIMESTAMP value encrypted (nominally) with `etype`.
        fn timestamp(etype: i32) -> Result<Vec<u8>, Box<dyn Error>> {
            Ok(der::encode(&EncryptedData {
                etype,
                kvno: None,
                cipher: vec![0x22; 32].into(),
            })?)
        }

        /// The QA failure scenario: PA-DATA for a D2-rejected enctype is refused.
        #[test]
        fn rejected_enctype_padata_is_refused_by_policy() -> Result<(), Box<dyn Error>> {
            let config = Config::parse("")?;
            let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
            for (etype, single_des) in [
                (1_i32, true),
                (3_i32, true),
                (23_i32, false),
                (16_i32, false),
            ] {
                let (mut registry, recorder) = observed()?;
                registry.register(mechanism(
                    "rogue",
                    &[2_i32],
                    vec![(2_i32, timestamp(etype)?)],
                ))?;
                let mut session = registry.preauth_session(&config, &policy);
                let failure = session
                    .respond(2, &[], b"body")
                    .err()
                    .ok_or("forbidden enctype admitted")?;
                assert_eq!(
                    recorded(&recorder)?,
                    consulted_then(Interface::ClientPreauth, "rogue", Some(Refusal::Policy)),
                    "{etype}: the policy refusal is reported as such"
                );
                let Failure::PolicyRefused { id, source } = &failure else {
                    return Err(format!("{etype}: {failure}").into());
                };
                assert_eq!(id, "rogue", "mechanism named");
                let rejected = matches!(
                    source,
                    Policy::RejectedFeature {
                        feature: _,
                        reason: _
                    }
                );
                let not_permitted =
                    matches!(source, Policy::EnctypeNotPermitted { etype: _, usage: _ });
                assert!(
                    if single_des { rejected } else { not_permitted },
                    "{etype}: {source}"
                );
            }
            let (mut registry, recorder) = observed()?;
            registry.register(mechanism("aes", &[2_i32], vec![(2_i32, timestamp(18)?)]))?;
            let mut session = registry.preauth_session(&config, &policy);
            assert_eq!(
                session.respond(2, &[], b"body")?.map(|data| data.len()),
                Some(1),
                "permitted enctype admitted"
            );
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::ClientPreauth, "aes", None),
                "an admitted answer is chosen"
            );
            Ok(())
        }

        /// A PA type the outgoing admission passes and the policy permits.
        const BOUNDED: i32 = 133;
        /// A PA type of no mechanism of the library that the admission passes.
        const ONE: i32 = 1_000;
        /// A second such PA type.
        const TWO: i32 = 1_001;
        /// A third such PA type.
        const THREE: i32 = 1_002;

        /// The answer of a mechanism is bounded in count and size and holds only PA types it
        /// registered: each row names the types, the answer and how the session treats it.
        fn answers_are_bounded_and_registered(
            config: &Config,
            policy: &CryptoPolicy,
        ) -> Result<(), Box<dyn Error>> {
            let huge = vec![0_u8; MAX_PADATA_BYTES + 1];
            let small = vec![0x01_u8];
            for (types, answer, verdict) in [
                (
                    &[BOUNDED][..],
                    vec![(1_i32, small.clone())],
                    Verdict::Malformed,
                ),
                (&[BOUNDED], vec![(BOUNDED, huge.clone())], Verdict::TooLarge),
                (
                    &[BOUNDED],
                    vec![(BOUNDED, small.clone()); 17],
                    Verdict::TooLarge,
                ),
                (
                    &[BOUNDED],
                    [
                        vec![(BOUNDED, huge.clone())],
                        vec![(BOUNDED, small.clone()); 16],
                    ]
                    .concat(),
                    Verdict::TooLarge,
                ),
                (
                    &[BOUNDED],
                    vec![(BOUNDED, small.clone()), (BOUNDED, huge.clone())],
                    Verdict::TooLarge,
                ),
                (
                    &[BOUNDED],
                    vec![(BOUNDED, huge), (BOUNDED, small.clone())],
                    Verdict::TooLarge,
                ),
                (&[ONE], vec![(ONE, small.clone())], Verdict::Accepted),
                (&[ONE], vec![(TWO, small.clone())], Verdict::Malformed),
                (
                    &[ONE],
                    vec![(ONE, small.clone()), (TWO, small.clone())],
                    Verdict::Malformed,
                ),
                (
                    &[ONE],
                    vec![(TWO, small.clone()), (ONE, small)],
                    Verdict::Malformed,
                ),
            ] {
                let row = format!("{types:?} answers {answer:?}");
                let (mut bounded, recorder) = observed()?;
                let count = answer.len();
                bounded.register(mechanism("bounded", types, answer))?;
                let mut session = bounded.preauth_session(config, policy);
                let first = types.first().copied().ok_or("a mechanism has a type")?;
                let result = session.respond(first, &[], b"body");
                assert_eq!(
                    recorded(&recorder)?,
                    consulted_then(Interface::ClientPreauth, "bounded", verdict.refusal()),
                    "{row}"
                );
                match (verdict, result) {
                    (Verdict::Accepted, Ok(Some(output))) => {
                        assert_eq!(output.len(), count, "{row}");
                    }
                    (Verdict::Malformed, Err(failure)) => assert!(
                        refuses_output(&failure, Interface::ClientPreauth, "bounded"),
                        "{row}: {failure}"
                    ),
                    // Each cause names the bound it exceeded; the count is checked first.
                    (Verdict::TooLarge, Err(failure)) => assert!(
                        matches!(
                            &failure,
                            Failure::OutputTooLarge {
                                interface: Interface::ClientPreauth,
                                id,
                                limit
                            } if id == "bounded"
                                && *limit == if count > MAX_PADATA_OUTPUTS {
                                    MAX_PADATA_OUTPUTS
                                } else {
                                    MAX_PADATA_BYTES
                                }
                        ),
                        "{row}: {failure}"
                    ),
                    (_, other) => return Err(format!("{row}: {other:?}").into()),
                }
            }
            Ok(())
        }

        /// A mechanism cannot register a D2 PA type or answer for a type it
        /// did not register, and its output is bounded.
        #[test]
        fn mechanism_bounds_and_types() -> Result<(), Box<dyn Error>> {
            let mut registry = Registry::new();
            for types in [
                &[14_i32][..],
                &[15_i32],
                &[],
                &[133_i32, 133_i32],
                &[133_i32, 14_i32],
                &[14_i32, 133_i32],
                &[133_i32, 15_i32],
                &[133_i32, 134_i32, 133_i32],
                &[133_i32, 134_i32, 134_i32],
                &[133_i32, 134_i32, 135_i32, 134_i32],
            ] {
                let failure = registry
                    .register(mechanism("draft9", types, Vec::new()))
                    .err()
                    .ok_or("bad PA types registered")?;
                assert!(
                    refuses_registration(&failure, Interface::ClientPreauth, "draft9"),
                    "{types:?}: {failure}"
                );
            }
            let config = Config::parse("")?;
            let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
            answers_are_bounded_and_registered(&config, &policy)?;
            let (mut unsupported, recorder) = observed()?;
            unsupported.register(mechanism("fast", &[136_i32], vec![(136_i32, vec![0x01])]))?;
            let mut session = unsupported.preauth_session(&config, &policy);
            let refusal = session
                .respond(136, &[], b"body")
                .err()
                .ok_or("unsupported PA type admitted")?;
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::ClientPreauth, "fast", Some(Refusal::Malformed)),
                "{refusal}"
            );
            assert!(
                matches!(
                    refusal,
                    Failure::MalformedOutput {
                        interface: _,
                        id: _,
                        reason: _
                    }
                ),
                "{refusal}"
            );
            Ok(())
        }

        /// A mechanism may register 32 PA types, not 33, and answer with 16
        /// PA-DATA of 64 KiB each, the inclusive bounds.
        #[test]
        fn mechanism_bounds_are_inclusive() -> Result<(), Box<dyn Error>> {
            let most: Vec<i32> = (1_000_i32..1_032_i32).collect();
            Registry::new().register(mechanism("most", &most, Vec::new()))?;
            let one_more: Vec<i32> = (1_000_i32..1_033_i32).collect();
            let too_many = Registry::new()
                .register(mechanism("more", &one_more, Vec::new()))
                .err()
                .ok_or("33 PA types registered")?;
            assert!(
                matches!(
                    too_many,
                    Failure::InvalidRegistration {
                        interface: _,
                        id: _,
                        reason: _
                    }
                ),
                "{too_many}"
            );
            let config = Config::parse("")?;
            let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
            for answer in [
                vec![(133_i32, vec![0; 0x0001_0000])],
                vec![(133_i32, vec![0x01]); 16],
            ] {
                let mut bounded = Registry::new();
                bounded.register(mechanism("bounded", &[133_i32], answer))?;
                let mut session = bounded.preauth_session(&config, &policy);
                assert!(
                    format!("{session:?}").contains("\"bounded\""),
                    "the session lists its mechanisms"
                );
                assert!(
                    session.respond(133, &[], b"body")?.is_some(),
                    "output at the bound accepted"
                );
            }
            Ok(())
        }

        /// State lives per exchange; rounds are bounded; failures are typed.
        #[test]
        fn per_exchange_state_and_round_bound() -> Result<(), Box<dyn Error>> {
            let config = Config::parse("")?;
            let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
            let mut registry = Registry::new();
            registry.register(mechanism(
                "cookie",
                &[133_i32, 150_i32],
                vec![(133_i32, Vec::new())],
            ))?;
            let mut first = registry.preauth_session(&config, &policy);
            let value = |data: Option<Vec<PaData>>| {
                let items = data?;
                items.first().map(|item| item.value.to_vec())
            };
            assert_eq!(
                value(first.respond(133, &[], b"")?),
                Some(vec![1]),
                "round 1"
            );
            assert_eq!(
                value(first.respond(133, &[], b"")?),
                Some(vec![2]),
                "state kept"
            );
            let (mut watched, recorder) = observed()?;
            watched.register(mechanism("cookie", &[150_i32], Vec::new()))?;
            let mut failing = watched.preauth_session(&config, &policy);
            drop(
                failing
                    .respond(150, &[], b"")
                    .err()
                    .ok_or("failure ignored")?,
            );
            assert_eq!(
                recorded(&recorder)?,
                consulted_then(Interface::ClientPreauth, "cookie", Some(Refusal::Failed)),
                "a failing mechanism is reported as failed"
            );
            let mut second = registry.preauth_session(&config, &policy);
            assert_eq!(
                value(second.respond(133, &[], b"")?),
                Some(vec![1]),
                "fresh state"
            );
            assert_eq!(second.respond(2, &[], b"")?, None, "unanswered type");
            let failure = second
                .respond(150, &[], b"")
                .err()
                .ok_or("failure ignored")?;
            assert!(
                matches!(
                    failure,
                    Failure::CallFailed {
                        interface: _,
                        id: _,
                        source: _
                    }
                ),
                "{failure}"
            );
            for _ in 2..MAX_PREAUTH_ROUNDS {
                drop(second.respond(133, &[], b"")?);
            }
            let exhausted = second
                .respond(133, &[], b"")
                .err()
                .ok_or("round bound ignored")?;
            assert!(
                matches!(exhausted, Failure::TooManyRounds { limit: 16 }),
                "{exhausted}"
            );
            Ok(())
        }

        /// Order, `[plugins] clpreauth` selection and PA-type conflicts.
        #[test]
        fn session_order_selection_and_conflicts() -> Result<(), Box<dyn Error>> {
            let recorder = Arc::new(Recorder::default());
            let mut registry = Registry::new();
            registry.register(Extension::LibraryObserver(Arc::<Recorder>::clone(
                &recorder,
            )))?;
            registry.register(mechanism("first", &[133_i32], vec![(133_i32, vec![0x01])]))?;
            registry.register(mechanism(
                "second",
                &[133_i32, 149_i32],
                vec![(149_i32, vec![0x02])],
            ))?;
            registry.register(mechanism("third", &[149_i32], vec![(149_i32, vec![0x03])]))?;
            let config = Config::parse("")?;
            let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
            let mut session = registry.preauth_session(&config, &policy);
            let answer = session.respond(149, &[], b"")?;
            assert_eq!(
                answer.and_then(|items| items.first().map(|item| item.value.to_vec())),
                Some(vec![0x03]),
                "conflicting mechanism skipped"
            );
            let events: Vec<String> = recorder
                .events
                .lock()
                .map_err(|_poisoned| "poisoned")?
                .clone();
            assert_eq!(
                events.first(),
                Some(&format!(
                    "{:?}",
                    Event::Refused {
                        interface: Interface::ClientPreauth,
                        id: "second",
                        reason: Refusal::Conflict,
                    }
                )),
                "conflict reported"
            );
            assert!(
                events.iter().all(|event| !event.contains("0x03")),
                "{events:?}"
            );
            let selected = Config::parse(
                "[plugins]\n clpreauth = {\n disable = first\n enable_only = encrypted_timestamp\n enable_only = second\n }\n",
            )?;
            assert_eq!(
                registry.enabled(Interface::ClientPreauth, &selected),
                ["second"],
                "selection"
            );
            let mut chosen = registry.preauth_session(&selected, &policy);
            assert_eq!(
                chosen
                    .respond(149, &[], b"")?
                    .and_then(|items| items.first().map(|item| item.value.to_vec())),
                Some(vec![0x02]),
                "selected mechanism answers"
            );
            // A mechanism is skipped when ANY earlier KEPT one holds ANY of its types: the
            // conflicting one may be the first or the last kept, and the shared type any of
            // the types of either mechanism.
            for (mechanisms, skipped) in [
                (
                    &[("a", &[ONE][..]), ("b", &[TWO]), ("c", &[TWO])][..],
                    Some("c"),
                ),
                (&[("a", &[ONE]), ("b", &[TWO]), ("c", &[ONE])], Some("c")),
                (&[("a", &[ONE]), ("b", &[TWO]), ("c", &[THREE])], None),
                (&[("a", &[ONE, TWO]), ("b", &[TWO])], Some("b")),
                (&[("a", &[TWO]), ("b", &[ONE, TWO])], Some("b")),
                (&[("a", &[ONE, TWO]), ("b", &[TWO, THREE])], Some("b")),
            ] {
                let (mut crowded, crowd) = observed()?;
                for (id, types) in mechanisms {
                    crowded.register(mechanism(id, types, Vec::new()))?;
                }
                drop(crowded.preauth_session(&config, &policy));
                let expected: Vec<String> = skipped
                    .map(|id| {
                        format!(
                            "{:?}",
                            Event::Refused {
                                interface: Interface::ClientPreauth,
                                id,
                                reason: Refusal::Conflict,
                            }
                        )
                    })
                    .into_iter()
                    .collect();
                assert_eq!(recorded(&crowd)?, expected, "{mechanisms:?}");
            }
            Ok(())
        }
    }
}
