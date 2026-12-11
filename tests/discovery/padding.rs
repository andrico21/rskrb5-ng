//! FU-DSC-P31: white space at the edge of a server entry is read alike by every reader of the
//! one text rule.
//!
//! The profile removes only ASCII padding, so Unicode white space (NBSP, U+0085, U+1680,
//! U+2000..U+200A, U+2028, U+2029, U+202F, U+205F, U+3000: what `str::trim` removes) reaches the
//! readers. Each reader must return, for a padded text, what it returns for the text without
//! padding.

#[cfg(feature = "spnego")]
use rskrb5_ng::kadm5;
use rskrb5_ng::{
    client::transport::{KdcEndpoint, KdcProtocol, Tokio},
    config::Config,
    discovery::{locate::EndpointRole, uri},
    transport::proxy::Url,
};

use crate::TestError;

/// The host and port a reader names, `None` when it refuses the text.
type Verdict = Option<(String, u16)>;

/// Every non-ASCII character that `str::trim` removes, found by program.
fn unicode_white_space() -> Vec<char> {
    (0x80_u32..=0x10_FFFF)
        .filter_map(char::from_u32)
        .filter(|ch| ch.is_whitespace())
        .collect()
}

/// A profile whose realm `A` holds one relation, `name = text`.
fn profile(name: &str, text: &str) -> Result<Config, TestError> {
    Ok(Config::parse(&format!(
        "[libdefaults]\ndns_lookup_kdc = false\n[realms]\n A = {{\n {name} = {text}\n }}\n"
    ))?)
}

/// The first server of `role` that the relation `name = text` names.
async fn located(name: &str, text: &str, role: EndpointRole) -> Result<Verdict, TestError> {
    let config = profile(name, text)?;
    let found = Tokio::new()
        .locator(&config)
        .locate(None, "A", role, KdcProtocol::Tcp)
        .await
        .ok()
        .and_then(|servers| {
            servers
                .first()
                .map(|server| (server.host.clone(), server.port))
        });
    Ok(found)
}

/// What `kadm5::admin_server` says about the profile `config`, where that module exists.
#[cfg(feature = "spnego")]
fn kadm5_verdicts(config: &Config) -> Vec<(&'static str, Verdict)> {
    let server = kadm5::admin_server(config, "A")
        .ok()
        .map(|server| (server.host().to_owned(), server.port()));
    vec![("kadm5::admin_server", server)]
}

/// Without the `spnego` feature there is no administration client to ask.
#[cfg(not(feature = "spnego"))]
const fn kadm5_verdicts(_config: &Config) -> Vec<(&'static str, Verdict)> {
    Vec::new()
}

/// What every reader of the text rule says about `text`, by reader name.
async fn readers(text: &str) -> Result<Vec<(&'static str, Verdict)>, TestError> {
    let mut verdicts = vec![
        ("configured", {
            KdcEndpoint::configured(KdcProtocol::Tcp, text)
                .ok()
                .map(|endpoint| (endpoint.host, endpoint.port))
        }),
        ("kdc", located("kdc", text, EndpointRole::Kdc).await?),
        (
            "master_kdc",
            located("master_kdc", text, EndpointRole::PrimaryKdc).await?,
        ),
        (
            "primary_kdc",
            located("primary_kdc", text, EndpointRole::PrimaryKdc).await?,
        ),
        (
            "kpasswd_server",
            located("kpasswd_server", text, EndpointRole::Kpasswd).await?,
        ),
        (
            "admin_server fallback",
            located("admin_server", text, EndpointRole::Kpasswd).await?,
        ),
        (
            "admin_server locator",
            located("admin_server", text, EndpointRole::Kadmin).await?,
        ),
        ("uri::host_port", uri::host_port(text, 88)),
    ];
    verdicts.extend(kadm5_verdicts(&profile("admin_server", text)?));
    Ok(verdicts)
}

/// Each padded form of `form` with the character `ch`: leading, trailing, both, doubled, and
/// `ch` in place of every blank inside the form.
fn padded(form: &str, ch: char) -> Vec<String> {
    vec![
        format!("{ch}{form}"),
        format!("{form}{ch}"),
        format!("{ch}{form}{ch}"),
        format!("{ch}{ch}{form}{ch}{ch}"),
    ]
}

/// A text that names a server, with the host and port the `configured` reader names.
const NAMED: [(&str, &str, u16); 7] = [
    ("host", "host", 88),
    ("host:749", "host", 749),
    ("[::1]:749", "::1", 749),
    ("[host]", "host", 88),
    ("[host]:0", "host", 0),
    ("::1", "::1", 88),
    ("fe80::1%eth0", "fe80::1%eth0", 88),
];

/// Texts that name no server whatever is around them: a blank or a colon inside, an empty part.
const UNNAMED: [&str; 9] = [
    "",
    "host:",
    "a:b",
    "host :749",
    "ho st",
    "[]",
    "[host",
    // A bracketed host that starts with Unicode white space is padding, not a name (FU-DSC-P39).
    "[\u{a0}host]",
    "[\u{3000}host]:749",
];

/// A padded entry is read as the entry without padding, by every reader.
#[tokio::test]
async fn unicode_padding_is_read_alike_by_every_reader() -> Result<(), TestError> {
    let white = unicode_white_space();
    assert_eq!(white.len(), 19, "{white:?}");
    for (form, host, port) in NAMED {
        let bare = readers(form).await?;
        let configured = bare.first().and_then(|(_, verdict)| verdict.clone());
        assert_eq!(configured, Some((host.to_owned(), port)), "{form:?}");
        for ch in &white {
            for text in padded(form, *ch) {
                let read = readers(&text).await?;
                assert_eq!(read, bare, "{text:?}");
            }
        }
        // Every reader that names the server names the same host.
        for (name, verdict) in bare {
            if let Some((named, _)) = verdict {
                assert_eq!(named, host, "{name}: {form:?}");
            }
        }
    }
    Ok(())
}

/// A text that names no server is refused by every reader, padded or not; a text of white space
/// only names none either (the profile cannot write an empty value, so that row is the padded one).
#[tokio::test]
async fn padding_never_makes_a_text_name_a_server() -> Result<(), TestError> {
    let white = unicode_white_space();
    for form in UNNAMED {
        let mut texts = vec![form.to_owned()];
        for ch in &white {
            texts.extend(padded(form, *ch));
        }
        for text in texts.into_iter().filter(|text| !text.is_empty()) {
            for (name, verdict) in readers(&text).await? {
                assert_eq!(verdict, None, "{name}: {text:?}");
            }
        }
    }
    Ok(())
}

/// A blank is ASCII (as MIT reads it): Unicode white space inside a host is a character of the
/// name, and every reader reads the same name.
#[tokio::test]
async fn unicode_white_space_inside_a_host_is_read_alike_by_every_reader() -> Result<(), TestError>
{
    for ch in unicode_white_space() {
        let text = format!("ho{ch}st");
        let named: Vec<_> = readers(&text)
            .await?
            .into_iter()
            .filter_map(|(name, verdict)| verdict.map(|(host, _)| (name, host)))
            .collect();
        for (name, host) in &named {
            assert_eq!(host, &text, "{name}: {text:?}");
        }
    }
    Ok(())
}

/// A padded `https://` entry is the proxy URL without padding, for the proxy URL parser and for
/// the endpoint reader that calls it first (FU-TST-P19).
#[test]
fn a_padded_proxy_url_is_read_as_the_bare_one() -> Result<(), TestError> {
    let white = unicode_white_space();
    assert_eq!(white.len(), 19, "{white:?}");
    for form in [
        "https://host:749/path",
        "https://host/",
        "https://[::1]:749/path",
    ] {
        let bare = Url::parse(form)?.ok_or("the bare form is a proxy URL")?;
        let endpoint = KdcEndpoint::configured(KdcProtocol::Udp, form)?;
        assert_eq!(endpoint.proxy.as_ref(), Some(&bare), "{form:?}");
        let mut padded_forms = padded(form, ' ');
        for ch in &white {
            padded_forms.extend(padded(form, *ch));
        }
        for text in padded_forms {
            let parsed = Url::parse(&text)?;
            assert_eq!(parsed.as_ref(), Some(&bare), "{text:?}");
            let read = KdcEndpoint::configured(KdcProtocol::Udp, &text)?;
            assert_eq!(read, endpoint, "{text:?}");
        }
    }
    Ok(())
}
