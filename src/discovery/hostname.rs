//! Hostname canonicalization for host-based service names (MIT `sn2princ.c`).
//!
//! `dns_canonicalize_hostname` selects DNS canonicalization (`true`), none
//! (`false`) or none first and DNS second (`fallback`); `rdns` adds a reverse
//! lookup of the address to the forward lookup; `qualify_shortname` gives the
//! domain suffix of a one-label name that DNS did not canonicalize.

use core::net::IpAddr;

use hickory_resolver::{TokioResolver, proto::rr};

use crate::{
    client::transport::Tokio,
    config::{Config, hostname::Canonicalization},
    discovery::records::{dns_resolver, owner_name},
    error::Client as Error,
    iana::error_code::KDC_ERR_S_PRINCIPAL_UNKNOWN,
};

/// Which host names a caller trusts to name a host-based service.
///
/// Canonicalization (DNS, a reverse lookup, `qualify_shortname`) proposes
/// names; none of them is authenticated. Host acquisition uses a proposed name
/// other than the requested host itself only when the policy approves it, so an
/// attacker who answers DNS cannot choose the service a ticket is requested for.
pub trait HostNamePolicy: Send + Sync {
    /// Whether `candidate`, a canonical form of the requested host `requested`
    /// (both lower case, without a trailing dot), may name the service.
    fn approves(&self, requested: &str, candidate: &str) -> bool;
}

impl<F> HostNamePolicy for F
where
    F: Fn(&str, &str) -> bool + Send + Sync,
{
    #[inline]
    fn approves(&self, requested: &str, candidate: &str) -> bool {
        self(requested, candidate)
    }
}

/// The longest host name canonicalized: a DNS name.
const MAX_HOST_BYTES: usize = 253;

/// The text of `name` when it is a host name: no label is empty, starts with a hyphen or holds a
/// byte other than a letter, a digit, a hyphen or an underscore, and it is not the root.
///
/// MIT takes the canonical name that `getaddrinfo` and `getnameinfo` give
/// (`src/lib/krb5/os/sn2princ.c:103-118`), and `glibc` does not give a name that is no host name.
/// The escaped text of such a name (`a\$b.example`) must not become the host of a service
/// principal. The lookup still counts as answered, so no `qualify_shortname` suffix is added to
/// the host (`sn2princ.c:123`).
fn host_text(name: &rr::Name) -> Option<String> {
    let host_label = |label: &[u8]| {
        label.first().is_some_and(|first| *first != b'-')
            && label
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    (!name.is_root() && name.iter().all(host_label)).then(|| name.to_ascii())
}

/// The host name of the reverse lookup of `ip` (MIT `getnameinfo`, `sn2princ.c:110-118`).
///
/// The first PTR record decides: a first record that is no host name gives none, and a later
/// record is not taken, as `getnameinfo` of `glibc` does.
async fn reverse_name(resolver: &TokioResolver, ip: IpAddr) -> Option<String> {
    let reverse = resolver.reverse_lookup(ip).await.ok()?;
    reverse
        .answers()
        .iter()
        .find_map(|record| {
            if let rr::RData::PTR(ptr) = &record.data {
                Some(host_text(&ptr.0))
            } else {
                None
            }
        })
        .flatten()
}

/// The suffix source for a one-label host name.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Qualify {
    /// `qualify_shortname` is not set: no suffix.
    ///
    /// MIT falls back to the first search domain of the system's DNS
    /// configuration (`src/lib/krb5/os/sn2princ.c:60-84`); this crate does not
    /// read the system resolver configuration to name a service, so a suffix
    /// must be set explicitly.
    Unset,
    /// `qualify_shortname = ""`: qualification is disabled.
    Disabled,
    /// The domain suffix.
    Suffix(String),
}

/// The canonicalization rules of a profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalizationPolicy {
    /// `dns_canonicalize_hostname`.
    mode: Canonicalization,
    /// `rdns`.
    reverse: bool,
    /// `qualify_shortname`.
    qualify: Qualify,
}

impl CanonicalizationPolicy {
    /// The policy of `config`'s `[libdefaults]`.
    #[must_use]
    #[inline]
    pub fn from_config(config: &Config) -> Self {
        let defaults = &config.libdefaults;
        Self {
            mode: defaults.dns_canonicalize_hostname,
            reverse: defaults.rdns.is_enabled(),
            qualify: match defaults.qualify_shortname.as_deref() {
                None => Qualify::Unset,
                Some("") => Qualify::Disabled,
                Some(suffix) => Qualify::Suffix(suffix.to_owned()),
            },
        }
    }

    /// Whether each form of the host name is made with DNS, in the order to try
    /// them (MIT `k5_canonprinc`, `sn2princ.c:270-308`): `true` is DNS only,
    /// `false` none, and `fallback` none first, then DNS.
    #[must_use]
    #[inline]
    pub const fn uses_dns(&self) -> &'static [bool] {
        match self.mode {
            Canonicalization::Never => &[false],
            Canonicalization::Fallback => &[false, true],
            Canonicalization::Always => &[true],
        }
    }

    /// The host name `host` in its canonical shape without DNS: lower case, no
    /// trailing dot, and the `qualify_shortname` suffix on a one-label name.
    #[must_use]
    #[inline]
    pub fn expand_without_dns(&self, host: &str) -> String {
        self.finish(host, host, false)
    }

    /// The canonical host name of `host`, with DNS when `use_dns`.
    ///
    /// With DNS the forward lookup's canonical name replaces `host`, and with
    /// `rdns` the name of a reverse lookup of the first address replaces that. A
    /// lookup that fails leaves the name as it was (MIT ignores every lookup
    /// failure here, `sn2princ.c:107-128`), and so does an answer whose name is no host
    /// name. A name longer than a DNS name, or one that forms no DNS name even by the
    /// relaxed rule, is never looked up.
    ///
    /// The `qualify_shortname` suffix goes only to a one-label name that no lookup
    /// answered: a lookup that failed, or one never made (a name that is too long or forms
    /// no DNS name). A lookup that returned, whatever the name it gave, and an IP literal
    /// are answers and are not qualified (`sn2princ.c:104-108,123`).
    ///
    /// # Security
    ///
    /// The answer is DNS data: it names the service principal to ask a KDC for
    /// and authenticates nothing. `dns_canonicalize_hostname = false` removes the
    /// reliance on DNS.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DnsResolverConfig`] when the resolver of `transport` cannot
    /// be built; no other failure is reported.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    #[inline]
    pub async fn expand(
        &self,
        transport: &Tokio,
        host: &str,
        use_dns: bool,
    ) -> Result<String, Error> {
        if !use_dns || host.len() > MAX_HOST_BYTES {
            return Ok(self.expand_without_dns(host));
        }
        let resolver = dns_resolver(transport.dns_server())?;
        let mut canonical = host.to_owned();
        let mut address = host.parse::<IpAddr>().ok();
        // MIT qualifies a one-label name only when `getaddrinfo` gave no answer
        // (`sn2princ.c:104-108,123`): an address literal and an answer whose name
        // is refused are answers.
        let mut answered = address.is_some();
        if address.is_none()
            && let Ok(owner) = owner_name(host)
            && let Ok(lookup) = resolver.lookup_ip(owner).await
        {
            answered = true;
            address = lookup.iter().next();
            if let Some(name) = lookup
                .as_lookup()
                .answers()
                .iter()
                .find(|record| matches!(record.data, rr::RData::A(_) | rr::RData::AAAA(_)))
                .and_then(|record| host_text(&record.name))
            {
                canonical = name;
            }
        }
        if self.reverse
            && let Some(ip) = address
            && let Some(name) = reverse_name(&resolver, ip).await
        {
            canonical = name;
        }
        Ok(self.finish(host, &canonical, answered))
    }

    /// The distinct canonical names of `host` in the order to try them.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::expand`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    #[inline]
    pub async fn candidates(&self, transport: &Tokio, host: &str) -> Result<Vec<String>, Error> {
        let mut names: Vec<String> = Vec::new();
        for use_dns in self.uses_dns() {
            let name = self.expand(transport, host, *use_dns).await?;
            if !names.contains(&name) {
                names.push(name);
            }
        }
        Ok(names)
    }

    /// Run `attempt` with the canonical names of `host` in order, made lazily,
    /// until one succeeds (MIT `k5_canonprinc` with `krb5_tkt_creds_step`,
    /// `sn2princ.c:270-308`, `get_creds.c:1292-1305`).
    ///
    /// A name is made only when the one before it did not do: with `fallback`
    /// the host itself is tried first and DNS is asked only after the KDC said
    /// that its principal is unknown. A name other than the host itself (folded)
    /// is tried only when `policy` approves it; a repeated name is skipped. The
    /// next name is tried only after `KDC_ERR_S_PRINCIPAL_UNKNOWN`; any other
    /// result of `attempt` ends the acquisition.
    ///
    /// # Security
    ///
    /// DNS and `qualify_shortname` only propose names: `policy` decides whether
    /// one may name the service. With `dns_canonicalize_hostname = true` (the
    /// default) DNS is asked before anything is sent; `false` makes no lookup.
    ///
    /// # Errors
    ///
    /// The error of the last `attempt`, the errors of [`Self::expand`], and
    /// [`Error::HostNameNotApproved`] when the policy refused every name.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe exactly when `attempt` is: DNS lookups change no state.
    #[inline]
    pub async fn acquire<T, F>(
        &self,
        transport: &Tokio,
        (host, policy): (&str, &dyn HostNamePolicy),
        mut attempt: F,
    ) -> Result<T, Error>
    where
        F: AsyncFnMut(&str) -> Result<T, Error>,
    {
        let requested = Self {
            mode: self.mode,
            reverse: false,
            qualify: Qualify::Disabled,
        }
        .expand_without_dns(host);
        let mut tried: Vec<String> = Vec::new();
        let mut unknown = None;
        for use_dns in self.uses_dns() {
            let name = self.expand(transport, host, *use_dns).await?;
            if tried.contains(&name) || (name != requested && !policy.approves(&requested, &name)) {
                continue;
            }
            match attempt(&name).await {
                Err(Error::Kdc(error)) if error.error_code() == KDC_ERR_S_PRINCIPAL_UNKNOWN => {
                    unknown = Some(Error::Kdc(error));
                }
                other => return other,
            }
            tried.push(name);
        }
        Err(unknown.unwrap_or(Error::HostNameNotApproved { host: requested }))
    }

    /// Qualify, fold and strip `canonical` (MIT `expand_hostname`, `sn2princ.c:121-144`).
    ///
    /// `answered` is whether DNS answered for `host` (a lookup that returned, or an address
    /// literal): MIT adds the suffix of `qualify_shortname` only to a one-label name that
    /// no lookup answered, however the answer's name is judged.
    fn finish(&self, host: &str, canonical: &str, answered: bool) -> String {
        let mut name = match &self.qualify {
            Qualify::Suffix(suffix) if !answered && !host.contains('.') => {
                format!("{host}.{suffix}")
            }
            Qualify::Suffix(_) | Qualify::Unset | Qualify::Disabled => canonical.to_owned(),
        };
        name.make_ascii_lowercase();
        if name.ends_with('.') {
            name.truncate(name.len().saturating_sub(1));
        }
        name
    }
}

/// The rule that names a host name.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use hickory_resolver::proto::rr::Name;

    use super::host_text;

    /// FU-DSC-P44: a name is a host name only when every label is a letter, digit, hyphen or
    /// underscore string that does not start with a hyphen, and the root is none.
    #[test]
    fn only_a_name_of_host_name_labels_gives_text() -> Result<(), Box<dyn Error>> {
        for (label, text) in [
            (b"my_host".as_slice(), Some("my_host.example.")),
            (b"xn--hst-bma", Some("xn--hst-bma.example.")),
            (b"Real-1", Some("Real-1.example.")),
            (b"a-", Some("a-.example.")),
            (b"_a", Some("_a.example.")),
            (b"09AZaz", Some("09AZaz.example.")),
            (b"-lead", None),
            (b"a$b", None),
            (b"a b", None),
            (b"a:b", None),
            (b"a\\b", None),
            (b"a.b", None),
            (b"a/b", None),
            (b"a@b", None),
            (b"a[b", None),
            (b"a`b", None),
            (b"a{b", None),
            (b"a\x00b", None),
            (b"a\x7fb", None),
            (b"h\xc3\xa9st", None),
        ] {
            let name = Name::from_labels([label, b"example"])?;
            assert_eq!(host_text(&name).as_deref(), text, "{label:?}");
            // The same label ending the name is judged alike.
            let last = Name::from_labels([b"host".as_slice(), label])?;
            assert_eq!(host_text(&last).is_some(), text.is_some(), "last {label:?}");
        }
        assert_eq!(host_text(&Name::root()), None);
        Ok(())
    }
}
