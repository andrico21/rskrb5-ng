//! Hostname canonicalization for host-based service names (MIT `sn2princ.c`).
//!
//! `dns_canonicalize_hostname` selects DNS canonicalization (`true`), none
//! (`false`) or none first and DNS second (`fallback`); `rdns` adds a reverse
//! lookup of the address to the forward lookup; `qualify_shortname` gives the
//! domain suffix of a one-label name that no DNS lookup answered.

use core::{cmp::Reverse, net::IpAddr};

use hickory_resolver::{
    Hosts, TokioResolver,
    proto::{op::Query, rr},
};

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
/// (`src/lib/krb5/os/sn2princ.c:103-118`), and `glibc` gives none for a DNS answer whose name is
/// no host name (for a hosts-table name it gives the name whatever it is: see [`reverse_name`]).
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

/// The name that names the host among the names that the hosts table lists for one address.
///
/// It is `localhost` when that is one of them, else the name with the most labels, of equal label
/// counts the first by lower-case text. The table keeps its names in a `HashMap` whose hasher is
/// random per table, so it has no line order to give: a name taken by position would change from
/// call to call. `getnameinfo` of `glibc` takes the first name of the first line that lists the
/// address, which is this name on the loopback lines of the stock hosts files of Debian, Ubuntu,
/// RHEL, Alpine, FreeBSD, SUSE, Docker, Kubernetes and WSL (`127.0.0.1 localhost
/// localhost.localdomain`, `::1 localhost ip6-localhost ip6-loopback`) and on a line that starts
/// with the host's full name (`127.0.1.1 host.domain host`). It is another name when
///
/// - the first name has fewer labels than another name of the line and is not `localhost`
///   (`10.0.0.1 krb kdc.example.com kdc`, `::1 localhost6 localhost6.localdomain6`);
/// - the first name has as many labels as another and comes later by text
///   (`10.0.0.2 zeta alpha`);
/// - a later line lists the address under a name that the rule prefers
///   (`192.168.65.254 host.docker.internal` and then `192.168.65.254 gateway.docker.internal`,
///   which Docker Desktop writes, and a first line `127.0.0.1 myhost.example.com myhost` before
///   `127.0.0.1 localhost`, the cloud-init template of Red Hat systems);
/// - the first name is `localhost.localdomain` and `localhost` follows it
///   (`127.0.0.1 localhost.localdomain localhost`, old Fedora).
///
/// Names are compared by their lower-case text, because `Name` equality is case-insensitive, and
/// by the text as written when that ties: two names that differ only in case give the same choice
/// in every order.
fn hosts_choice<'names>(
    names: impl IntoIterator<Item = &'names rr::Name>,
) -> Option<&'names rr::Name> {
    names.into_iter().min_by_key(|name| {
        let written = name.to_ascii();
        let text = written.to_ascii_lowercase();
        (
            text != "localhost.",
            Reverse(name.num_labels()),
            text,
            written,
        )
    })
}

/// The PTR names of `records`, in the order of the records.
fn ptr_names(records: &[rr::Record]) -> impl Iterator<Item = &rr::Name> {
    records.iter().filter_map(|record| {
        if let rr::RData::PTR(ptr) = &record.data {
            Some(&ptr.0)
        } else {
            None
        }
    })
}

/// The name that `hosts` gives `ip` by [`hosts_choice`], or `None` when it does not list the
/// address.
fn hosts_name(hosts: &Hosts, ip: IpAddr) -> Option<rr::Name> {
    let listed =
        hosts.lookup_static_host(&Query::query(rr::Name::from(ip), rr::RecordType::PTR))?;
    hosts_choice(ptr_names(listed.answers())).cloned()
}

/// The first address that `hosts` lists for `owner`: an IPv6 address before an IPv4 one, in the
/// order of the resolver's own lookup, and the addresses of one name in the order of the file.
fn hosts_address(hosts: &Hosts, owner: &rr::Name) -> Option<IpAddr> {
    [rr::RecordType::AAAA, rr::RecordType::A]
        .into_iter()
        .find_map(|kind| {
            hosts
                .lookup_static_host(&Query::query(owner.clone(), kind))?
                .answers()
                .iter()
                .find_map(|record| record.data.ip_addr())
        })
}

/// The host name of the reverse lookup of `ip` (MIT `getnameinfo`, `sn2princ.c:110-118`).
///
/// An address that `hosts` lists is named by the table, by [`hosts_choice`]; any other address
/// by the resolver, with the first record of the server's answer. The name chosen decides: a
/// name that is no host name gives none, and no other name is taken, as `getnameinfo` of `glibc`
/// does for a DNS answer. For a hosts-table name `glibc` gives the first name of the line
/// whatever it is (`10.0.0.13 *.wild.example plain` gives `*.wild.example`, and
/// `10.0.0.14 plain2 *.wild2.example` gives `plain2`), so this refusal is stricter.
///
/// # Cancel safety
///
/// cancel-safe: a DNS lookup changes no state.
async fn reverse_name(resolver: &TokioResolver, hosts: &Hosts, ip: IpAddr) -> Option<String> {
    if let Some(listed) = hosts_name(hosts, ip) {
        return host_text(&listed);
    }
    let reverse = resolver.reverse_lookup(ip).await.ok()?;
    ptr_names(reverse.answers()).next().and_then(host_text)
}

/// The answer of the forward lookup of a host.
struct Forward {
    /// The first address of a DNS answer, which the reverse lookup names. A host that the hosts
    /// table lists has none: the table names it as it names its address, which is the name that
    /// the reverse lookup of that address would give.
    address: Option<IpAddr>,
    /// The canonical name, when it is a host name.
    name: Option<String>,
}

/// The forward lookup of `owner` (MIT `getaddrinfo` with `AI_CANONNAME`, `sn2princ.c:101-108`),
/// or `None` when nothing answers.
///
/// The hosts table answers before DNS is asked, as the `files` source of `getaddrinfo` does, and
/// names the host as it names the first address that it lists for it. Any other host is looked up
/// by DNS, and its canonical name is the name of the first address record.
///
/// # Cancel safety
///
/// cancel-safe: a DNS lookup changes no state.
async fn forward(resolver: &TokioResolver, hosts: &Hosts, owner: rr::Name) -> Option<Forward> {
    if let Some(ip) = hosts_address(hosts, &owner) {
        return Some(Forward {
            address: None,
            name: hosts_name(hosts, ip).and_then(|name| host_text(&name)),
        });
    }
    let lookup = resolver.lookup_ip(owner).await.ok()?;
    let name = lookup
        .as_lookup()
        .answers()
        .iter()
        .find(|record| matches!(record.data, rr::RData::A(_) | rr::RData::AAAA(_)))
        .and_then(|record| host_text(&record.name));
    Some(Forward {
        address: lookup.iter().next(),
        name,
    })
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
    /// The system hosts file answers before DNS is asked, as the `files` source of `getaddrinfo`
    /// does: a host that it lists is named, with or without `rdns`, as the table names the first
    /// address that it lists for the host (an IPv6 address before an IPv4 one), and no DNS question
    /// is sent for it; an address that it lists is named by the table, not by a PTR question. The
    /// table names an address by `localhost` when it is one of its names, else by the name with
    /// the most labels, of equal label counts the first by text, which is the same from call to
    /// call. `getaddrinfo` and `getnameinfo` of `glibc` take the first name of the first line
    /// that lists the host or the address: the same name on the loopback lines of the stock
    /// hosts files of Debian, Ubuntu, RHEL, Alpine, FreeBSD, SUSE, Docker, Kubernetes and WSL and
    /// on a line that starts with the host's full name (`127.0.1.1 host.domain host`), another
    /// name when the first name has fewer labels than another name of the line or as many and is
    /// later by text, or when a later line lists a name that this rule prefers (a host that such
    /// a line adds to an address, `127.0.0.1 kubernetes.docker.internal` after
    /// `127.0.0.1 localhost`, is named `localhost` here, with or without `rdns`, where `glibc`
    /// names it by its own name without `rdns`). Any other address is named by the first PTR
    /// record of the DNS answer.
    ///
    /// A hosts file that cannot be read is an empty table, as it is for the resolver's own table: a
    /// byte that is not UTF-8, as in a Latin-1 comment, is enough. Every lookup then goes to
    /// DNS, and a loopback address is named by the resolver's own `localhost` zone.
    ///
    /// The `qualify_shortname` suffix goes only to a one-label name that no lookup
    /// answered: a lookup that failed, or one never made (a name that is too long or forms
    /// no DNS name). A lookup that returned, whatever the name it gave, and an IP literal
    /// are answers and are not qualified (`sn2princ.c:104-108,123`). An IP literal is what
    /// [`IpAddr`] parses. The numeric forms that `inet_aton` also accepts (`2130706433`,
    /// `0x7f000001`, `127.1`) are looked up as names, and an IPv6 literal with a zone
    /// (`fe80::1%eth0`) forms no DNS name and is not looked up; neither is an answer, so a
    /// one-label one may be qualified and a numeric form does not get the reverse name of its
    /// address, where MIT's `getaddrinfo` answers them as numeric.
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
        self.expand_with_hosts(transport, host, &Hosts::from_system().unwrap_or_default())
            .await
    }

    /// [`Self::expand`] with DNS, over the hosts table `hosts`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::expand`].
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    async fn expand_with_hosts(
        &self,
        transport: &Tokio,
        host: &str,
        hosts: &Hosts,
    ) -> Result<String, Error> {
        let resolver = dns_resolver(transport.dns_server())?;
        let mut canonical = host.to_owned();
        let mut address = host.parse::<IpAddr>().ok();
        // MIT qualifies a one-label name only when `getaddrinfo` gave no answer
        // (`sn2princ.c:104-108,123`): an address literal and an answer whose name
        // is refused are answers.
        let mut answered = address.is_some();
        if address.is_none()
            && let Ok(owner) = owner_name(host)
            && let Some(found) = forward(&resolver, hosts, owner).await
        {
            answered = true;
            address = found.address;
            if let Some(name) = found.name {
                canonical = name;
            }
        }
        if self.reverse
            && let Some(ip) = address
            && let Some(name) = reverse_name(&resolver, hosts, ip).await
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
    use alloc::{collections::BTreeSet, sync::Arc};
    use core::{
        error::Error,
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };
    use std::io::ErrorKind;

    use hickory_resolver::proto::rr::Name;
    use tokio::time::timeout;

    use super::{CanonicalizationPolicy, Hosts, host_text, hosts_choice, reverse_name};
    use crate::{client::transport::Tokio, config::Config, discovery::records::dns_resolver};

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

    /// Every ordering of `items`.
    fn permutations<T>(items: &[T]) -> Vec<Vec<T>>
    where
        T: Clone,
    {
        let Some((first, rest)) = items.split_first() else {
            return vec![Vec::new()];
        };
        let mut all = Vec::new();
        for shorter in permutations(rest) {
            for at in 0..=shorter.len() {
                let mut one = shorter.clone();
                one.insert(at, first.clone());
                all.push(one);
            }
        }
        all
    }

    /// FU-DSC-P47, FU-DSC-P49 and FU-TST-P54: the name chosen among the names of one hosts address
    /// is the same for every ordering of them.
    ///
    /// It is `localhost` of any case when it is one of the names, else the name with the most
    /// labels (not the longest text), of equal label counts the first by lower-case text and then
    /// by the text as written. The first rows are lines of real hosts files, where `glibc` takes
    /// the first name of the line, which is this name; the others pin the parts of the key.
    #[test]
    fn the_name_chosen_for_a_hosts_address_does_not_depend_on_the_order()
    -> Result<(), Box<dyn Error>> {
        for (line, chosen) in [
            (
                ["host.domain.example.", "host."].as_slice(),
                "host.domain.example.",
            ),
            (
                ["pod.svc.ns.svc.cluster.local.", "pod."].as_slice(),
                "pod.svc.ns.svc.cluster.local.",
            ),
            (
                ["kdc.example.com.", "kdc.", "krb."].as_slice(),
                "kdc.example.com.",
            ),
            (
                ["ip6-localhost.", "ip6-loopback."].as_slice(),
                "ip6-localhost.",
            ),
            (["3b2f4c8d5e6a."].as_slice(), "3b2f4c8d5e6a."),
            (["a.b.", "averyverylongsinglelabelname."].as_slice(), "a.b."),
            (["B.example.", "a.example."].as_slice(), "a.example."),
            (
                ["Host.Example.", "host.example."].as_slice(),
                "Host.Example.",
            ),
            (["LOCALHOST.", "a.b."].as_slice(), "LOCALHOST."),
            (
                ["localhost.", "ip6-localhost.", "ip6-loopback."].as_slice(),
                "localhost.",
            ),
            (
                [
                    "localhost.",
                    "localhost.localdomain.",
                    "localhost4.",
                    "localhost4.localdomain4.",
                ]
                .as_slice(),
                "localhost.",
            ),
        ] {
            let names = line
                .iter()
                .map(Name::from_ascii)
                .collect::<Result<Vec<_>, _>>()?;
            for ordering in permutations(&names) {
                let found = hosts_choice(&ordering).map(Name::to_ascii);
                assert_eq!(found.as_deref(), Some(chosen), "{ordering:?}");
            }
        }
        assert_eq!(hosts_choice([]), None);
        Ok(())
    }

    /// FU-DSC-P47: the reverse name of an address that a hosts table lists under several names is
    /// the same for every table, and a chosen name that is no host name gives none.
    ///
    /// `expand` reads the system hosts file twice, into the table that it passes and into the table
    /// of the resolver, and a table keeps its names in a `HashMap` whose hasher is random per
    /// table: each pair of tables below is built anew from the same lines, so the order in which
    /// the resolver's table would give the names differs between pairs (and answers if the passed
    /// table were not consulted first, without a question to a server). The second address lists a
    /// wildcard name with more labels than its plain name: the wildcard is chosen, is no host name,
    /// and the plain name is not taken instead.
    #[tokio::test]
    async fn the_reverse_name_of_a_hosts_address_is_the_same_for_every_table()
    -> Result<(), Box<dyn Error>> {
        const LINES: &str = "10.9.9.9 host.domain.example host\n10.9.9.8 *.wild.example plain\n";
        let listed = IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9));
        let wildcard = IpAddr::V4(Ipv4Addr::new(10, 9, 9, 8));
        // The server is never asked: a hosts table answers.
        let mut resolver = dns_resolver(Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 9)))?;
        let mut seen = BTreeSet::new();
        for _ in 0_u8..64_u8 {
            let mut hosts = Hosts::default();
            hosts.read_hosts_conf(LINES.as_bytes())?;
            let mut own = Hosts::default();
            own.read_hosts_conf(LINES.as_bytes())?;
            resolver.set_hosts(Arc::new(own));
            let _was_new = seen.insert((
                reverse_name(&resolver, &hosts, listed).await,
                reverse_name(&resolver, &hosts, wildcard).await,
            ));
        }
        assert_eq!(
            seen,
            BTreeSet::from([(Some("host.domain.example.".to_owned()), None)])
        );
        Ok(())
    }

    /// The policy of a profile with the given `[libdefaults]` lines.
    fn policy(lines: &str) -> Result<CanonicalizationPolicy, Box<dyn Error>> {
        Ok(CanonicalizationPolicy::from_config(&Config::parse(
            &format!("[libdefaults]\n{lines}\n"),
        )?))
    }

    /// `expand` over `lines` as the hosts table, with a DNS server that is never asked.
    async fn expand_over(
        lines: &str,
        settings: &str,
        host: &str,
    ) -> Result<String, Box<dyn Error>> {
        let mut hosts = Hosts::default();
        hosts.read_hosts_conf(lines.as_bytes())?;
        let transport = Tokio::new().with_dns_server("127.0.0.1:9")?;
        let policy = policy(settings)?;
        // A table answers, so nothing is asked of the server: a mutation that asks it fails at once
        // with the elapsed deadline instead of waiting for the resolver's retries.
        let expanded = timeout(
            Duration::from_secs(5),
            policy.expand_with_hosts(&transport, host, &hosts),
        )
        .await?;
        Ok(expanded?)
    }

    /// FU-DSC-P50: a host that the hosts table lists as an alias is named by the table with and
    /// without `rdns`.
    ///
    /// MIT takes `ai_canonname` of `getaddrinfo`, which `glibc` gives as the first name of the line
    /// (`sn2princ.c:107-108`); the crate takes the name that the table gives the address.
    #[tokio::test]
    async fn a_host_that_the_hosts_table_lists_as_an_alias_is_named_by_the_table()
    -> Result<(), Box<dyn Error>> {
        for rdns in ["false", "true"] {
            for host in ["myhost", "MyHost.", "myhost.example.com"] {
                assert_eq!(
                    expand_over(
                        "10.9.9.9 myhost.example.com myhost\n",
                        &format!("rdns = {rdns}"),
                        host
                    )
                    .await?,
                    "myhost.example.com",
                    "{host} rdns = {rdns}"
                );
            }
        }
        Ok(())
    }

    /// FU-DSC-P50: the address of a listed host is the first address that the table lists for it.
    ///
    /// An IPv6 address comes before an IPv4 one, and an address that only DNS or the resolver's own
    /// `localhost` zone knows is never taken. The hosts files of Ubuntu and WSL list `localhost` on
    /// `127.0.0.1` and `::1` under the other names `ip6-localhost ip6-loopback`: the resolver
    /// answers `localhost` with `::1` first, and the host then took the name of that line.
    #[tokio::test]
    async fn the_address_of_a_listed_host_is_the_first_that_the_table_lists()
    -> Result<(), Box<dyn Error>> {
        for rdns in ["false", "true"] {
            let settings = format!("rdns = {rdns}");
            assert_eq!(
                expand_over(
                    "127.0.0.1 localhost\n::1 ip6-localhost ip6-loopback\n",
                    &settings,
                    "localhost"
                )
                .await?,
                "localhost",
                "{settings}"
            );
            assert_eq!(
                expand_over(
                    "10.1.1.1 dual dual.v4.example\nfd00::1 dual dual.v6.example\n",
                    &settings,
                    "dual"
                )
                .await?,
                "dual.v6.example",
                "{settings}"
            );
        }
        Ok(())
    }

    /// FU-DSC-P45 and FU-DSC-P50: a listed host is an answer, so `qualify_shortname` does not
    /// qualify it, and a name that is no host name does not name it.
    #[tokio::test]
    async fn a_listed_host_is_an_answer_whose_refused_name_keeps_the_host()
    -> Result<(), Box<dyn Error>> {
        for rdns in ["false", "true"] {
            let settings = format!("rdns = {rdns}\nqualify_shortname = corp.example");
            assert_eq!(
                expand_over("10.9.9.8 solo\n", &settings, "solo").await?,
                "solo",
                "{settings}"
            );
            assert_eq!(
                expand_over("10.9.9.7 *.wild.example plain\n", &settings, "plain").await?,
                "plain",
                "{settings}"
            );
        }
        Ok(())
    }

    /// FU-TST-P53: a hosts file with a byte that is not UTF-8 cannot be read, so `expand` reads
    /// no table and the lookups go to DNS, as the resolver's own table does.
    ///
    /// `Hosts::from_system` is `Err` for such a file (a comment in Latin-1 is enough) and `expand`
    /// takes `unwrap_or_default()` of it, an empty table.
    #[test]
    fn a_hosts_file_with_a_byte_that_is_not_utf8_gives_no_table() -> Result<(), Box<dyn Error>> {
        let mut hosts = Hosts::default();
        let error = hosts
            .read_hosts_conf(b"127.0.0.1 localhost\n# caf\xe9\n10.0.0.30 kdc\n".as_slice())
            .err()
            .ok_or("a line that is not UTF-8 was read")?;
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        Ok(())
    }
}
