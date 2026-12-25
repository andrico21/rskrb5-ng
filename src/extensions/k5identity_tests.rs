//! `.k5identity` grammar and pattern tests (MIT 1.22.2 `ccselect_k5identity.c`).

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use crate::{
        ccache::Principal,
        extensions::k5identity::{choose, fnmatch},
    };

    /// A host-based server principal `service/host@REALM`.
    fn server(service: &str, host: &str, realm: &str) -> Principal {
        Principal::new(realm, 3, vec![service.to_owned(), host.to_owned()])
    }

    /// The principal `name@realm` as `krb5_parse_name` builds it.
    fn user(name: &str, realm: &str) -> Principal {
        Principal::new(realm, 1, vec![name.to_owned()])
    }

    /// The principal the first matching line of `file` names.
    fn chosen(
        file: &[u8],
        target: &Principal,
        default_realm: Option<&str>,
    ) -> Result<Principal, Box<dyn Error>> {
        Ok(choose(file, target, default_realm).ok_or("no line matched")?)
    }

    /// Globs follow `fnmatch(pattern, text, 0)`.
    #[test]
    fn fnmatch_follows_posix_flags_zero() {
        for case in [
            ("*.example.com", "www.example.com", true),
            ("*.example.com", "example.com", false),
            ("*", "", true),
            ("", "", true),
            ("", "a", false),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("?", "/", true),
            ("?", ".", true),
            ("*a*b", "xaxxb", true),
            ("*a*b", "xaxxbc", false),
            ("[a-c]x", "bx", true),
            ("[a-c]x", "ax", true),
            ("[a-c]x", "cx", true),
            ("[a-c]x", "dx", false),
            ("[[:punct:]]", "-", true),
            ("[[:punct:]]", "a", false),
            ("[[:space:]]", "\u{b}", true),
            ("[[:space:]]", "\u{c}", true),
            ("[!a]", "b", true),
            ("[!a]", "a", false),
            ("[!]a]", "b", true),
            ("[!]a]", "]", false),
            ("[!]a]", "a", false),
            ("[\\]]", "]", true),
            ("[\\]]", "\\", false),
            ("[a\\-c]", "-", true),
            ("[a\\-c]", "b", false),
            ("[^a]", "a", false),
            ("[]a]", "]", true),
            ("[a-]", "-", true),
            ("[[:digit:]]*", "7up", true),
            ("[[:upper:]]", "a", false),
            ("\\*", "*", true),
            ("\\*", "a", false),
            ("a\\", "a\\", false),
            ("[ab", "[ab", true),
            ("*", "a/b", true),
            ("*", ".hidden", true),
        ] {
            assert_eq!(
                fnmatch(case.0.as_bytes(), case.1.as_bytes()),
                case.2,
                "{} against {}",
                case.0,
                case.1
            );
        }
    }

    /// An unknown class name makes the bracket match nothing until an item
    /// matched, as in glibc.
    ///
    /// The name is one glibc's `wctype` does not know in the C locale; a
    /// bracket that matched before it skips it, and a text that is not a name
    /// (`z`, upper case) is a set of bytes.
    #[test]
    fn unknown_class_names_refuse_until_an_item_matches() -> Result<(), Box<dyn Error>> {
        for (pattern, text, expected) in [
            ("[[:foo:]]", "[]", false),
            ("[[:foo:]]", "f", false),
            ("[[:foo:]]", ":]", false),
            ("X[[:foo:]]Y", "XfY", false),
            ("*[[:foo:]]", "a", false),
            ("[![:foo:]]", "a", false),
            ("[[::]]", "a", false),
            ("[b[:foo:]]", "a", false),
            ("[a[:foo:]]", "a", true),
            ("[[:z:]]", "z]", true),
            ("[[:Alpha:]]", "A]", true),
            ("[[:alpha:]]", "a", true),
            ("[[:alpha:]", "a", false),
        ] {
            assert_eq!(
                fnmatch(pattern.as_bytes(), text.as_bytes()),
                expected,
                "{pattern} against {text}"
            );
        }
        // Every constraint that matches a pattern refuses the unknown class,
        // over texts that its bytes, read as a set, would match.
        let bracketed = server("o]", "f]", "[]");
        for constraint in ["realm", "service", "host"] {
            let unknown = format!("bob@R {constraint}=[[:foo:]]\n");
            assert_eq!(
                choose(unknown.as_bytes(), &bracketed, None),
                None,
                "{unknown}"
            );
            let known = format!("bob@R {constraint}=[[:graph:]]]\n");
            assert_eq!(
                chosen(known.as_bytes(), &bracketed, None)?,
                user("bob", "R"),
                "{known}"
            );
        }
        Ok(())
    }

    /// Collating symbols, equivalence classes and malformed brackets follow glibc.
    ///
    /// A single-byte collating symbol `[.c.]` and an equivalence class `[=c=]`
    /// stand for their byte, as in glibc's C locale; before an earlier item
    /// matched, an empty, longer or unterminated symbol and a range with no
    /// end make the bracket match nothing, as does a bracket glibc refuses,
    /// and a text that is not one of them is a set of bytes.
    #[test]
    fn collating_symbols_and_malformed_brackets_follow_glibc() {
        for case in [
            ("[[.a.]]", "a", true),
            ("[[.a.]]", "[]", false),
            ("[[=a=]]", "a", true),
            ("[[=a=]]", "=]", false),
            ("EXAMPLE.[[.O.]]RG", "EXAMPLE.ORG", true),
            ("[![.a.]]", "b", true),
            ("[[.-.]]", "-", true),
            ("[a-[.c.]]", "b", true),
            ("[[.a.]-c]", "b", true),
            ("[[.a.]-]", "a", false),
            ("[[.ab.]]", "a", false),
            ("[[..]]", ".", false),
            ("[a[..]]", "a", true),
            ("[[.]", "[", false),
            ("[*-", "[-", false),
            ("[a-", "[a-", false),
            ("[a-\\", "a", false),
            ("[a[=]", "a", false),
            ("[[=]", "[", true),
            ("[[=ab=]]", "a]", true),
        ] {
            assert_eq!(
                fnmatch(case.0.as_bytes(), case.1.as_bytes()),
                case.2,
                "{} against {}",
                case.0,
                case.1
            );
        }
    }

    /// A class or equivalence class that misses lets the next item decide.
    ///
    /// The byte outside `[:digit:]` or `[=a=]` falls through to the items
    /// after it, a negated bracket matches when every item missed, and a `[`
    /// that opens no class, symbol or equivalence class is a byte, as in
    /// glibc's C locale. A reversed range matches nothing, also from its
    /// first byte, and a `-` before `]` is a byte.
    #[test]
    fn missed_bracket_items_fall_through_as_in_glibc() {
        for case in [
            ("x][![.a.]]", "x]b", true),
            ("x][![=a=]]", "x]b", true),
            ("x[a-c]", "x[", false),
            ("x[[.a.]]", "x[", false),
            ("x[[=a=]]", "x[", false),
            ("[a-c]", "[", false),
            ("[[.a.]]", "[", false),
            ("[[=a=]]", "[", false),
            ("[]a[.b.]]", "]", true),
            ("[[=a=]]", "b", false),
            ("[![=a=]]", "b", true),
            ("[![=a=]]", "a", false),
            ("[[=a=]b]", "b", true),
            ("[[=a=][:digit:]]", "5", true),
            ("[[:digit:]a]", "a", true),
            ("[[:digit:]a]", "1", true),
            ("[[:digit:]]", "a", false),
            ("[![:digit:]]", "a", true),
            ("[![:digit:]]", "1", false),
            ("[[]", "[", true),
            ("[a[]", "[", true),
            ("[[a]", "a", true),
            ("[![]", "a", true),
            ("[a-]", "a", true),
            ("[a-]]", "a]", true),
            ("[c-a]", "c", false),
            ("[c-a]", "a", false),
            ("[!c-a]", "c", true),
            ("[[.c.]-a]", "c", false),
            ("[[.a.]-]", "-", true),
            ("[[.a.]-]", "]", false),
            ("[Z-[]", "[", true),
            ("[A-[]", "B", true),
            ("[A-[]", "\\", false),
        ] {
            assert_eq!(
                fnmatch(case.0.as_bytes(), case.1.as_bytes()),
                case.2,
                "{} against {}",
                case.0,
                case.1
            );
        }
    }

    /// The items after a matched one are skipped as glibc's `matched:` loop does.
    ///
    /// A `[` that opens nothing is a byte, a class name ends at its first byte
    /// outside `a`..`y` and an equivalence class must be one byte closed by
    /// `=]`, else the bracket matches nothing; a bracket left unclosed after
    /// the match is a literal `[`.
    #[test]
    fn items_after_a_match_are_skipped_as_in_glibc() {
        for case in [
            ("[a[]", "a", true),
            ("[a[:b:]]", "a", true),
            ("[a[:b]x]", "ax]", true),
            ("[a[:b]x]", "a", false),
            ("[a[:y:]]", "a", true),
            ("[a[:y:]]", "a]", false),
            ("[a[:z:]]", "a", false),
            ("[a[:z:]]", "a]", true),
            ("[a[:yz:]]", "a]", true),
            ("[[", "[[", true),
            ("[[a", "[[a", true),
            ("[a[:b:]", "a", false),
            ("[a[:alpha:]", "a", false),
            ("[a[=x=]]", "a", true),
            ("[a[=xy]]", "a", false),
            ("[a[=xy]]", "a]", false),
            ("[a[.b.]]", "a", true),
        ] {
            assert_eq!(
                fnmatch(case.0.as_bytes(), case.1.as_bytes()),
                case.2,
                "{} against {}",
                case.0,
                case.1
            );
        }
    }

    /// The first line whose constraints the server satisfies wins.
    #[test]
    fn first_matching_line_wins() -> Result<(), Box<dyn Error>> {
        let file = b"# comment\n\
            alice@OTHER.ORG realm=OTHER.ORG\n\
            bob@EXAMPLE.ORG service=HTTP host=*.example.org\n\
            carol@EXAMPLE.ORG realm=EXAMPLE.ORG\n";
        let web = server("HTTP", "www.example.org", "EXAMPLE.ORG");
        assert_eq!(
            chosen(file, &web, None)?,
            user("bob", "EXAMPLE.ORG"),
            "service and host constraints"
        );
        let mail = server("imap", "mail.example.org", "EXAMPLE.ORG");
        assert_eq!(
            chosen(file, &mail, None)?,
            user("carol", "EXAMPLE.ORG"),
            "realm constraint"
        );
        let other = server("HTTP", "www.other.org", "OTHER.ORG");
        assert_eq!(
            chosen(file, &other, None)?,
            user("alice", "OTHER.ORG"),
            "first line"
        );
        assert_eq!(
            chosen(b"bob@R\trealm=EXAMPLE.ORG\r\n", &web, None)?,
            user("bob", "R"),
            "a tab separates fields and a CRLF ends the line"
        );
        Ok(())
    }

    /// The host is folded to lower case before matching; the pattern is not.
    #[test]
    fn host_is_folded_but_not_the_pattern() -> Result<(), Box<dyn Error>> {
        let upper = server("HTTP", "WWW.EXAMPLE.ORG", "EXAMPLE.ORG");
        assert_eq!(
            chosen(b"bob@R host=www.example.org\n", &upper, None)?,
            user("bob", "R"),
            "folded host"
        );
        assert_eq!(
            choose(b"bob@R host=WWW.EXAMPLE.ORG\n", &upper, None),
            None,
            "pattern compared as written"
        );
        assert_eq!(
            choose(b"bob@R realm=example.org\n", &upper, None),
            None,
            "realm is not folded"
        );
        Ok(())
    }

    /// Unknown, malformed and host constraints on a non-host server never match.
    #[test]
    fn unknown_or_malformed_constraints_never_match() -> Result<(), Box<dyn Error>> {
        let web = server("HTTP", "www.example.org", "EXAMPLE.ORG");
        for line in [
            "bob@R color=blue\n",
            "bob@R realm\n",
            "bob@R Realm=EXAMPLE.ORG\n",
            "#bob@R\n",
            "\n",
            "   \t\n",
        ] {
            assert_eq!(choose(line.as_bytes(), &web, None), None, "{line}");
        }
        let plain = user("svc", "EXAMPLE.ORG");
        assert_eq!(
            choose(b"bob@R service=svc\n", &plain, None),
            None,
            "service needs a host-based server"
        );
        assert_eq!(
            chosen(b"bob@R realm=EXAMPLE.ORG\n", &plain, None)?,
            user("bob", "R"),
            "realm applies to any server"
        );
        Ok(())
    }

    /// A server text with a NUL byte matches no pattern.
    ///
    /// MIT matches a copy of the text as a C string (`k5memdup0`,
    /// `ccselect_k5identity.c:53,64`), which ends at the NUL. Here the
    /// constraint on that text never matches, wherever the NUL is, and the
    /// constraints on the other texts still do.
    #[test]
    fn a_server_text_with_a_nul_byte_matches_no_pattern() -> Result<(), Box<dyn Error>> {
        for text in ["\0AB", "A\0B", "AB\0"] {
            for (name, target, others) in [
                ("realm", server("HTTP", "h", text), "service=HTTP host=h"),
                ("service", server(text, "h", "R"), "realm=R host=h"),
                ("host", server("HTTP", text, "R"), "realm=R service=HTTP"),
            ] {
                for pattern in ["*", "???", "[!x]*"] {
                    let line = format!("bob@R {name}={pattern}\n");
                    assert_eq!(
                        choose(line.as_bytes(), &target, None),
                        None,
                        "{line} {text:?}"
                    );
                }
                let line = format!("bob@R {others}\n");
                assert_eq!(
                    chosen(line.as_bytes(), &target, None)?,
                    user("bob", "R"),
                    "{line} {text:?}"
                );
            }
        }
        for (name, target) in [
            ("realm", server("HTTP", "h", "AxB")),
            ("service", server("AxB", "h", "R")),
            ("host", server("HTTP", "axb", "R")),
        ] {
            let line = format!("bob@R {name}=???\n");
            assert_eq!(
                chosen(line.as_bytes(), &target, None)?,
                user("bob", "R"),
                "{line}"
            );
        }
        Ok(())
    }

    /// A line whose text up to its NUL byte would match never matches.
    ///
    /// The NUL ends a pattern, follows the principal or a blank, or comes
    /// before the tail of a line longer than 255 bytes. MIT's `parse_line`
    /// reads the line as a C string, which ends at the NUL
    /// (`ccselect_k5identity.c:96-125,177`), and chooses `bob@R` for each line
    /// below; here none matches.
    #[test]
    fn a_line_that_matches_up_to_its_nul_byte_never_matches() -> Result<(), Box<dyn Error>> {
        let web = server("HTTP", "www.example.org", "EXAMPLE.ORG");
        let long = format!("bob@R\0{}\n", "x".repeat(300));
        for line in [
            &b"bob@R realm=EXAMPLE.ORG\0junk\n"[..],
            b"bob@R realm=EXAMPLE.ORG\0 host=nomatch\n",
            b"bob@R\0 realm=NOPE\n",
            b"bob@R realm=EXAMPLE.ORG \0\n",
            long.as_bytes(),
        ] {
            assert_eq!(choose(line, &web, Some("D")), None, "{line:?}");
        }
        assert_eq!(
            chosen(b"bob@R realm=EXAMPLE.ORG\n", &web, Some("D"))?,
            user("bob", "R"),
            "the line without a NUL"
        );
        Ok(())
    }

    /// A line that holds a NUL byte never matches.
    ///
    /// This holds also when the NUL is inside a pattern that would match the
    /// server here. MIT's pattern ends at the NUL
    /// (`ccselect_k5identity.c:96-125`), so `[!\0]*` is the unterminated `[!`,
    /// which glibc's `fnmatch` matches only as the literal text `[!`, so it
    /// does not match `EXAMPLE.ORG`.
    #[test]
    fn a_line_with_a_nul_byte_never_matches() -> Result<(), Box<dyn Error>> {
        let web = server("HTTP", "www.example.org", "EXAMPLE.ORG");
        for line in [
            &b"bob@R realm=[!\0]*\n"[..],
            b"bob@R realm=[\0-Z]*\n",
            b"bob@R realm=[\0E]XAMPLE.ORG\n",
            b"bob@R realm=*\0\n",
            b"bob@R service=[!\0]*\n",
            b"bob@R service=\0*\n",
            b"bob@R host=[\0w]ww.example.org\n",
            b"bob@R host=*[!\0]\n",
            b"\0bob@R realm=*\n",
            b"bob@R realm=*\0",
        ] {
            assert_eq!(choose(line, &web, Some("D")), None, "{line:?}");
        }
        assert_eq!(
            chosen(b"bob@R realm=[!x]* service=* host=*\n", &web, Some("D"))?,
            user("bob", "R"),
            "the patterns without a NUL"
        );
        Ok(())
    }

    /// `krb5_parse_name` rules: escapes, components, default realm.
    #[test]
    fn principal_field_parses_like_krb5_parse_name() -> Result<(), Box<dyn Error>> {
        let web = server("HTTP", "www.example.org", "EXAMPLE.ORG");
        assert_eq!(
            chosen(b"bob\n", &web, Some("DEFAULT.ORG"))?,
            user("bob", "DEFAULT.ORG"),
            "default realm"
        );
        assert_eq!(choose(b"bob\n", &web, None), None, "no realm, no default");
        assert_eq!(
            chosen(b"host/a.example.org@R\n", &web, None)?,
            Principal::new("R", 1, vec!["host".to_owned(), "a.example.org".to_owned()]),
            "components"
        );
        assert_eq!(
            chosen(b"a\\/b\\@c@R\n", &web, None)?,
            user("a/b@c", "R"),
            "escaped separators"
        );
        for line in [
            "bob@R@S\n",
            "bob@R/x\n",
            "bob@\n",
            "bob\\\n",
            "bob\\n@R\n",
            "bob/@R\n",
            "bo\\tb@R\n",
            "bo\\bb@R\n",
            "bo\\0b@R\n",
            "/bob@R\n",
            "a//b@R\n",
            "@R\n",
        ] {
            assert_eq!(choose(line.as_bytes(), &web, Some("D")), None, "{line}");
        }
        // At most MAX_NAMES (32) components match, as the doc of `parse_principal` says.
        let components = |count: usize| {
            (0..count)
                .map(|index| format!("c{index}"))
                .collect::<Vec<_>>()
                .join("/")
        };
        for (count, matches) in [(32, true), (33, false)] {
            let line = format!("{}@R\n", components(count));
            let found = choose(line.as_bytes(), &web, None).map(|found| found.components.len());
            assert_eq!(found, matches.then_some(count), "{count} components");
        }
        // A name that is not UTF-8 never matches, as a control character does not.
        for line in [&b"bob@R\xff\n"[..], b"b\xffb@R\n"] {
            assert_eq!(choose(line, &web, Some("D")), None, "{line:?}");
        }
        Ok(())
    }

    /// A line MIT reads whole matches; a longer one never does.
    ///
    /// MIT reads a line with `fgets` into a 256-byte buffer
    /// (`ccselect_k5identity.c:158,177`): a line whose text before its trailing
    /// blanks fits 255 bytes is read whole; a longer one, which MIT splits into
    /// pieces it parses as lines, never matches here, nor does any piece of it,
    /// and the next line is read.
    #[test]
    fn overlong_lines_never_match() -> Result<(), Box<dyn Error>> {
        let web = server("HTTP", "www.example.org", "EXAMPLE.ORG");
        for length in [254_usize, 255, 256] {
            let text = format!("bob@R realm={}", "*".repeat(length.saturating_sub(12)));
            assert_eq!(text.len(), length, "{length}-byte text");
            let whole = (length <= 255).then(|| user("bob", "R"));
            for (ending, expected) in [
                ("", whole.clone()),
                ("\n", whole.clone()),
                ("\r\n", whole.clone()),
                (" \t\r \n", whole.clone()),
                (" carol@R\n", None),
                ("\nalice@R\n", whole.or_else(|| Some(user("alice", "R")))),
            ] {
                let line = format!("{text}{ending}");
                let context = format!("{length} bytes, ending {ending:?}");
                match expected {
                    Some(principal) => assert_eq!(
                        chosen(line.as_bytes(), &web, Some("D"))?,
                        principal,
                        "{context}"
                    ),
                    None => assert_eq!(choose(line.as_bytes(), &web, Some("D")), None, "{context}"),
                }
            }
        }
        Ok(())
    }
}
