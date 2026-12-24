//! Profile composition for application defaults, capaths and plugin interfaces.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use rskrb5_ng::config::{Config, ConfigDiagnostic, ParseMode, section_values::Route};

    /// MIT's four appdefault levels are selected independently with exact case.
    #[test]
    fn appdefaults() -> Result<(), Box<dyn Error>> {
        let config = Config::parse(
            "[appdefaults]\n option = global\n R = {\n option = realm\n }\n App = {\n option = app\n R = {\n option = specific\n flag = on\n }\n }\n",
        )?;
        for (app, realm, expected) in [
            ("App", "R", "specific"),
            ("App", "OTHER", "app"),
            ("other", "R", "realm"),
            ("app", "r", "global"),
        ] {
            assert_eq!(config.appdefault(app, realm, "option"), Some(expected));
        }
        assert_eq!(config.appdefault_boolean("App", "R", "flag")?, Some(true));
        assert_eq!(config.appdefault("App", "R", "absent"), None);
        drop(
            config
                .appdefault_boolean("App", "R", "option")
                .err()
                .ok_or("nonboolean accepted")?,
        );
        Ok(())
    }

    /// Capaths preserve case, direct edges, intermediate order and relation finals.
    #[test]
    fn capaths() -> Result<(), Box<dyn Error>> {
        for ending in ["", "\n[capaths]\n Client = {\n Server = ignored\n }\n"] {
            let config = Config::parse(&format!(
                "[capaths]\n Client = {{\n Server = First\n Server* = Second\n Direct = .\n }}\n{ending}"
            ))?;
            assert_eq!(
                config.capath("Client", "Server"),
                Some(&Route::Via(vec!["First".to_owned(), "Second".to_owned()]))
            );
            assert_eq!(config.capath("Client", "Direct"), Some(&Route::Direct));
            assert_eq!(config.capath("client", "Server"), None);
            assert!(
                config.diagnostics().is_empty(),
                "{:?}",
                config.diagnostics()
            );
        }
        drop(
            Config::parse("[capaths]\n A = {\n B = .\n B = C\n }\n")
                .err()
                .ok_or("mixed direct route accepted")?,
        );
        Ok(())
    }

    /// Exact and dotted/bare suffix mappings retain established MIT behavior.
    #[test]
    fn domain_realm() -> Result<(), Box<dyn Error>> {
        let config = Config::parse(
            "[domain_realm]\n exact.example = EXACT\n .example = CHILD\n example = APEX\n",
        )?;
        for (host, expected) in [
            ("EXACT.EXAMPLE", "EXACT"),
            ("other.example", "CHILD"),
            ("example", "APEX"),
        ] {
            assert_eq!(config.resolve_realm(host), Some(expected));
        }
        Ok(())
    }

    /// FU-CFG-P07: a host that holds a NUL byte has no `[domain_realm]` realm.
    ///
    /// The NUL is at its first, a middle or its last byte, and no suffix after
    /// it maps either; `realm_for_host` then gives the default realm. MIT looks
    /// up the C string, which ends at the NUL (`hostrealm_profile.c:63-74`).
    #[test]
    fn a_host_that_holds_a_nul_has_no_domain_realm() -> Result<(), Box<dyn Error>> {
        let config = Config::parse(
            "[libdefaults]\n default_realm = DEFAULT\n[domain_realm]\n www = WWW\n \
             .other.example = OTHER\n other.example = APEX\n",
        )?;
        for host in [
            "\0www.other.example",
            "www\0.other.example",
            "www.other\0.example",
            "\0.other.example",
            "www.other.example\0",
            "www\0",
            "\0",
        ] {
            assert_eq!(config.resolve_realm(host), None, "{host:?}");
            assert_eq!(config.realm_for_host(host), Some("DEFAULT"), "{host:?}");
        }
        assert_eq!(config.resolve_realm("www.other.example"), Some("OTHER"));
        assert_eq!(config.resolve_realm("www"), Some("WWW"));
        Ok(())
    }

    /// Plugin values accumulate as individual names, never whitespace token lists.
    ///
    /// The control of a client interface (`ccselect`) is effective, so Strict
    /// mode accepts it; a KDC-side interface (`certauth`) has no consumer here
    /// and Strict mode refuses it as an unknown path.
    fn plugin(key: &str) -> Result<(), Box<dyn Error>> {
        use rskrb5_ng::error::Config as Failure;
        for interface in ["ccselect", "certauth"] {
            let text = format!(
                "[plugins]\n {interface} = {{\n {key} = first\n {key}* = second\n {key} = ignored\n }}\n"
            );
            let config = Config::parse(&text)?;
            let selected = config.plugins.get(interface).ok_or("plugin interface")?;
            let names = if key == "disable" {
                &selected.disable
            } else {
                &selected.enable_only
            };
            assert_eq!(names, &["first", "second"]);
            let strict = Config::parse_with_mode(&text, ParseMode::Strict);
            if interface == "ccselect" {
                assert!(
                    config.diagnostics().is_empty(),
                    "{:?}",
                    config.diagnostics()
                );
                assert!(strict.is_ok(), "{strict:?}");
            } else {
                assert!(
                    matches!(
                        &strict,
                        Err(Failure::UnknownRelation { path })
                            if path == &["plugins", interface, key]
                    ),
                    "{strict:?}"
                );
            }
        }
        Ok(())
    }
    /// Disabled plugins retain ordered profile names.
    #[test]
    fn disable() -> Result<(), Box<dyn Error>> {
        plugin("disable")
    }
    /// Enabled-only plugins retain ordered profile names.
    #[test]
    fn enable_only() -> Result<(), Box<dyn Error>> {
        plugin("enable_only")
    }
    /// Dynamic modules are refused regardless of mode.
    #[test]
    fn module() -> Result<(), Box<dyn Error>> {
        for mode in [ParseMode::Compatible, ParseMode::Strict] {
            drop(
                Config::parse_with_mode(
                    "[plugins]\n clpreauth = {\n module = name:/never-load\n }\n",
                    mode,
                )
                .err()
                .ok_or("module accepted")?,
            );
        }
        Ok(())
    }

    /// Empty and populated server-only sections construct production diagnostics.
    #[test]
    fn server_sections() -> Result<(), Box<dyn Error>> {
        for section in ["kdcdefaults", "dbmodules", "logging"] {
            for body in ["", "option = value"] {
                let config = Config::parse(&format!("[{section}]\n {body}\n"))?;
                assert!(config.diagnostics().iter().any(|item| matches!(item, ConfigDiagnostic::ServerOnly { section: name } if *name == section)));
            }
        }
        Ok(())
    }

    /// Repeated app blocks and finals preserve first values at each precedence level.
    #[test]
    fn appdefault_composition() -> Result<(), Box<dyn Error>> {
        for section in ["[appdefaults]", "[appdefaults]*"] {
            let config = Config::parse(&format!(
                "{section}\n App = {{\n R = {{\n option* = first\n }}\n }}\n[appdefaults]\n App = {{\n R = {{\n option = second\n }}\n }}\n"
            ))?;
            assert_eq!(config.appdefault("App", "R", "option"), Some("first"));
        }
        Ok(())
    }

    /// Primary metadata selects its own list before the legacy master fallback.
    #[test]
    fn primary_kdc_precedence() -> Result<(), Box<dyn Error>> {
        for (extra, expected) in [("", "master"), ("primary_kdc = primary", "primary")] {
            let config = Config::parse(&format!(
                "[realms]\n R = {{\n master_kdc = master\n {extra}\n }}\n"
            ))?;
            assert_eq!(config.realm("R").ok_or("realm")?.primary_kdc, [expected]);
        }
        Ok(())
    }

    /// The clpreauth controls are effective: both are admitted, in both modes.
    #[test]
    fn clpreauth_controls_are_admitted() -> Result<(), Box<dyn Error>> {
        use rskrb5_ng::config::ParseMode;
        for assignment in ["disable = encrypted_timestamp", "enable_only = pkinit"] {
            for mode in [ParseMode::Compatible, ParseMode::Strict] {
                let config = Config::parse_with_mode(
                    &format!("[plugins]\n clpreauth = {{\n {assignment}\n }}\n"),
                    mode,
                )?;
                assert!(config.diagnostics().is_empty(), "{assignment}");
            }
        }
        Ok(())
    }

    /// A malformed later plugin entry is the error: the clpreauth control before it is not refused.
    #[test]
    fn clpreauth_control_does_not_mask_later_entries() -> Result<(), Box<dyn Error>> {
        use rskrb5_ng::error::Config as Failure;
        for assignment in ["disable = encrypted_timestamp", "enable_only = pkinit"] {
            let input = format!(
                "[plugins]\n clpreauth = {{\n {assignment}\n }}\n interface = {{\n disable = \"two modules\"\n }}\n"
            );
            let failure = Config::parse(&input)
                .err()
                .ok_or("the malformed entry was accepted")?;
            assert!(
                matches!(
                    failure,
                    Failure::InvalidLine {
                        section: _,
                        line: _,
                        text: _
                    }
                ),
                "{failure:?}"
            );
        }
        Ok(())
    }

    /// Nonempty typed subtrees round-trip through serde without losing path keys.
    #[cfg(feature = "serde")]
    #[test]
    fn section_serde_roundtrip() -> Result<(), Box<dyn Error>> {
        for section in [
            "[appdefaults]\n App = {\n R = {\n value = original\n }\n }\n",
            "[capaths]\n A = {\n B = C\n }\n",
        ] {
            let config = Config::parse(section)?;
            let encoded = serde_json::to_string(&config)?;
            let decoded: Config = serde_json::from_str(&encoded)?;
            assert_eq!(decoded.applications, config.applications);
            assert_eq!(decoded.capaths, config.capaths);
        }
        Ok(())
    }
}
