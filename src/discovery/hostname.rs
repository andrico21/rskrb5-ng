//! Hostname canonicalization for host-based service names (MIT `sn2princ.c`).
//!
//! `dns_canonicalize_hostname` selects DNS canonicalization (`true`), none
//! (`false`) or none first and DNS second (`fallback`); `rdns` adds a reverse
//! lookup of the address to the forward lookup; `qualify_shortname` gives the
//! domain suffix of a one-label name that no lookup answered.

use alloc::sync::Arc;
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    panic::AssertUnwindSafe,
    str::FromStr as _,
};
use std::{
    fs::File,
    io::{self, Read as _},
    panic::catch_unwind,
    path::Path,
    sync::{Mutex, PoisonError},
};

use hickory_resolver::{TokioResolver, config::ResolveHosts, proto::rr};
use tokio::{
    runtime::Handle,
    sync::{Semaphore, SemaphorePermit, oneshot},
    task::JoinHandle,
};

use crate::{
    client::transport::Tokio,
    config::{Config, hostname::Canonicalization},
    discovery::records::{MAX_HOST_BYTES, dns_resolver_with_hosts, owner_name},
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

/// The text of `name` when it is a host name.
///
/// No label holds a byte other than a letter, a digit, a hyphen or an underscore, the first label
/// does not start with a hyphen, and the name is not the root. A hosts-table name must also have
/// no label that starts with a hyphen: it is read by the rule that forms the names this crate
/// asks ([`owner_name`]). A `Name` has no empty label (`Label::from_raw_bytes` of `hickory-proto`
/// 0.26.3 refuses an empty slice and every `Name` constructor goes through it, and the wire
/// decoder reads a zero length byte as the end of the name), so no check for one is made.
///
/// MIT takes the canonical name that `getaddrinfo` and `getnameinfo` give
/// (`src/lib/krb5/os/sn2princ.c:103-118`), and `glibc` gives none for a DNS answer whose name is
/// no host name (for a hosts-table name it gives the name whatever it is: see [`reverse_name`]).
/// Its check (`res_hnok`) refuses a hyphen at the start of the first label only, to keep the name
/// from being read as a program option (`binary_leading_dash` of `res-name-checking.c`), so a
/// label after the first may start with one (`a.-x.example`); the rule for a name this crate asks
/// ([`owner_name`]) refuses a hyphen-led label at any position, and stays stricter there. `glibc`
/// accepts the root and gives the root name `.` for it, which MIT's trailing-dot removal turns
/// into the empty name (`sn2princ.c:139-143` of `krb5-1.22.2-final`); this refuses it. The escaped
/// text of a name that is none (`a\$b.example`) must not become the host of a service principal.
/// The lookup still counts as answered, so no `qualify_shortname` suffix is added to the host
/// (`sn2princ.c:123`).
///
/// The text is the labels as they are, joined by dots, with the root dot of a fully qualified
/// name: the resolver's escaped text would write a label-initial hyphen as `\-`.
fn host_text(name: &rr::Name) -> Option<String> {
    let host_label = |(index, label): (usize, &[u8])| {
        (index > 0 || label.first() != Some(&b'-'))
            && label
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if name.is_root() || !name.iter().enumerate().all(host_label) {
        return None;
    }
    let labels: Vec<String> = name
        .iter()
        .map(|label| label.iter().map(|byte| char::from(*byte)).collect())
        .collect();
    let mut text = labels.join(".");
    if name.is_fqdn() {
        text.push('.');
    }
    Some(text)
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

/// The resolver of `expand`: it reads no hosts file, the table of [`HostsTable::system_reader`] is
/// the only source of the file.
///
/// The builder of the resolver reads and parses the whole system hosts file with no bound unless
/// it is told to use none, so a resolver that is given another table afterwards would still read
/// the file, and the bound of [`MAX_HOSTS_BYTES`] would protect nothing.
///
/// # Errors
///
/// Returns [`Error::DnsResolverConfig`] when the resolver cannot be built.
fn expand_resolver(transport: &Tokio) -> Result<TokioResolver, Error> {
    dns_resolver_with_hosts(transport.dns_server(), ResolveHosts::Never)
}

/// The most bytes of the system hosts file that are read: 16 MiB.
const MAX_HOSTS_BYTES: u64 = 16 * 1024 * 1024;

/// The most reads of the hosts file that run at once for calls polled in a Tokio runtime: 4.
///
/// A read opens the file and reads and parses up to [`MAX_HOSTS_BYTES`] of it, which takes about
/// 0.25 s of one core and holds about 120 MB while it runs, for a file of the bound. A read made
/// inline, as before it moved to the blocking pool, ran on the thread of its caller, so no more
/// reads ran at once than there were threads that polled a call. On the pool every call that has to
/// read had a thread of its own, up to the 512 of the pool, so a burst of 160 calls over a file of
/// the bound held 4.1 GB and 172 threads, and a burst of 1000 calls over a file of 1 MiB took the
/// whole pool, so that a `spawn_blocking` of another user waited 1.6 s (a release build, 8 workers,
/// `ulimit -v 8000000`, 2026-12-22). With 4 permits the same bursts held 0.65 GB and 16 threads,
/// and 80 MB and 18 threads, and that other `spawn_blocking` did not wait; 100 calls over a file of
/// 1 MiB were all answered in 0.4 s. 4 is a choice, not a measured optimum: it keeps a burst over
/// the largest file near the 0.9 GB that the inline reads of 8 workers held, and a single call that
/// no other read contends with takes as long as it did without the bound (a file of 5 MiB: 63 ms
/// without and 64 ms with it, the medians of 8 runs each, which ranged from 56 to 71 ms). A call
/// polled outside a runtime reads on its own thread, takes no permit and is not counted.
const MAX_HOSTS_READS: usize = 4;

/// The permits of the reads of the hosts file, [`MAX_HOSTS_READS`] of them.
///
/// One for the whole process, not one per runtime or per call: the memory and the cores that a read
/// takes do not depend on the runtime that polls the call. A permit is taken before the pool of
/// that runtime is asked for a thread, so a call whose pool has no free thread (none of its threads
/// is idle and it already runs `max_blocking_threads` of them, so that it queues the read instead
/// of starting a thread) holds its permit while its read waits in the queue of that pool, and the
/// calls of every other runtime that have to read wait for the permits that such calls hold; a
/// call that is dropped before its read has started gives its permit back and leaves one empty task
/// in the queue of the pool until a thread of the pool is free ([`table_on_pool`]).
static HOSTS_READS: Semaphore = Semaphore::const_new(MAX_HOSTS_READS);

/// The system hosts file, at the path that `Hosts::from_system` of `hickory-resolver` 0.26.3
/// reads (`src/hosts.rs`, `hosts_path`).
#[cfg(unix)]
const SYSTEM_HOSTS: &str = "/etc/hosts";

/// The system hosts file on Windows, through the object-manager link `\SystemRoot`.
///
/// `hickory-resolver` 0.26.3 reads `%SystemRoot%\System32\drivers\etc\hosts`, the same file. The
/// link avoids the `SystemRoot` variable: the ambient-input gate (`tests/ambient_guard.rs`)
/// admits no read of it on this path, and no environment variable decides which file names a
/// service.
#[cfg(windows)]
const SYSTEM_HOSTS: &str = r"\\?\GLOBALROOT\SystemRoot\System32\drivers\etc\hosts";

/// No system hosts file is known: the open fails and the table is empty, as the empty
/// `Hosts` of `hickory-resolver` on such a target.
#[cfg(not(any(unix, windows)))]
const SYSTEM_HOSTS: &str = "";

/// One line of the hosts file that gives an address a name.
#[derive(Debug, Eq, PartialEq)]
struct HostsLine {
    /// The address.
    address: IpAddr,
    /// The names in the order written, lower case; never empty.
    names: Vec<String>,
}

impl HostsLine {
    /// The name that the line gives its address and its names: the first, when it is a host name.
    ///
    /// `getaddrinfo` and `getnameinfo` of `glibc` take the first name of the line, as its bytes. A
    /// first name that is no host name gives none, and no later name is taken in its place: the
    /// line names nothing, as a DNS answer whose name is refused does (see [`host_text`]). The
    /// text becomes a DNS name by the crate's one rule for a name from text ([`owner_name`]), which
    /// refuses a backslash: the name parser would read `a\b` as the escape that makes `ab`. A
    /// hosts-table name must also have no label that starts with a hyphen: it is read by the rule
    /// that forms the names this crate asks, which refuses it in every label (`ab.-cd.ef`), where a
    /// DNS answer is refused for the first label only.
    fn name(&self) -> Option<String> {
        host_text(&owner_name(self.names.first()?).ok()?)
    }
}

/// The lines of a hosts file that give an address a name, in the order of the file.
///
/// `glibc` names an address and a host by the first line, in file order, that lists it, so the
/// order is kept: the resolver's own table keeps its names in a `HashMap` and has no order to give.
#[derive(Debug, Default, Eq, PartialEq)]
struct HostsTable {
    /// The lines, in the order of the file.
    lines: Vec<HostsLine>,
}

impl HostsTable {
    /// The table of `text`, read as the `files` source of `getaddrinfo` in `glibc` reads a hosts
    /// file: its bytes by the classes of the C locale, not its text by those of Unicode. A
    /// byte-order mark at the start is dropped, a line ends at its first NUL or `#`, its words are
    /// separated by [`is_hosts_space`], the first is an IP address (`IpAddr` syntax) and the others
    /// are names, lower-cased by ASCII only (the Kelvin sign is no `k`). A line without an address
    /// or without a name is ignored.
    fn parse(text: &str) -> Self {
        let lines = text
            .strip_prefix('\u{feff}')
            .unwrap_or(text)
            .lines()
            .filter_map(|line| {
                let code = line
                    .split_once(['\0', '#'])
                    .map_or(line, |(code, _ignored)| code);
                let mut words = code.split(is_hosts_space).filter(|word| !word.is_empty());
                let address = IpAddr::from_str(words.next()?).ok()?;
                let names: Vec<String> = words.map(str::to_ascii_lowercase).collect();
                (!names.is_empty()).then_some(HostsLine { address, names })
            })
            .collect();
        Self { lines }
    }

    /// The table of a hosts file as its read gave it.
    ///
    /// A file that cannot be read, is not UTF-8 or is larger than [`MAX_HOSTS_BYTES`] is an empty
    /// table, and no error: every lookup then goes to DNS. `hickory-resolver` does the same for the
    /// table it reads itself (`Hosts::from_system().unwrap_or_default()`) when the file cannot be
    /// read or is not UTF-8, and a byte that is not UTF-8, as in a Latin-1 comment, is enough. The
    /// cap is this crate's: `hickory-resolver` reads the whole file without a bound, and the
    /// largest block list that `StevenBlack/hosts` publishes as a hosts file is 5.0 MB
    /// (2026-12-16), so 16 MiB only stops a path that is no hosts file (a device, a runaway
    /// file) from filling memory. The resolver of `expand` reads no hosts file ([`expand_resolver`]),
    /// so this is the one read of the file in a call.
    fn from_read(read: io::Result<Vec<u8>>) -> Self {
        read.ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map_or_else(Self::default, |text| Self::parse(&text))
    }

    /// The read of the system hosts file, as a closure that any thread may run.
    ///
    /// The closure opens the file, reads at most [`MAX_HOSTS_BYTES`] of it and parses it, which
    /// takes about 0.25 s for a file of the bound (a release build): [`Sources::hosts`] runs it on
    /// the blocking pool of the runtime.
    ///
    /// The tests of `expand` read a file of their own, which a test injects on its thread: the
    /// system file is the machine's, and no test may change it. A `thread_local!` is invisible to
    /// the thread that runs the closure, so what the test injected is taken here, on the thread
    /// that makes the closure, and moved into it.
    fn system_reader() -> impl FnOnce() -> Self + Send + 'static {
        #[cfg(test)]
        let injected = tests::injected();
        move || {
            #[cfg(test)]
            if let Some(file) = injected {
                return file.table();
            }
            Self::from_path(SYSTEM_HOSTS)
        }
    }

    /// The table of the hosts file at `path`.
    fn from_path(path: impl AsRef<Path>) -> Self {
        Self::from_read(File::open(path).and_then(|file| read_bounded(file, MAX_HOSTS_BYTES)))
    }

    /// The first line that lists `address`: the line that names the address.
    ///
    /// `glibc` reads the address of a line for the family of the query (`files-hosts.c`,
    /// `parse_line`), so an IPv4-mapped IPv6 address (`::ffff:10.0.0.1`) and the IPv4 address that
    /// it maps are one address: a line that lists either names both. For a query that is an IPv4
    /// address a `::1` line is also the line of `127.0.0.1`, in any spelling of `::1`; the rule is
    /// one way, so a mapped query (`::ffff:127.0.0.1`) and `::1` itself are IPv6 queries that a
    /// `::1` line and a `127.0.0.1` line, respectively, do not name. An IPv4-compatible address
    /// (`::10.0.0.1`) is an address of its own in the file.
    fn hosts_name(&self, address: IpAddr) -> Option<&HostsLine> {
        let canonical = address.to_canonical();
        let loopback = address == IpAddr::V4(Ipv4Addr::LOCALHOST);
        self.lines.iter().find(|line| {
            line.address.to_canonical() == canonical
                || (loopback && line.address == IpAddr::V6(Ipv6Addr::LOCALHOST))
        })
    }

    /// The first line that lists `host` among its names: the line that gives the host its address
    /// and its name. `host` is compared by its ASCII lower-case text, as `glibc` compares the text,
    /// so a host written with its root dot (`kdc.`) does not find the entry `kdc`.
    fn hosts_address(&self, host: &str) -> Option<&HostsLine> {
        let text = host.to_ascii_lowercase();
        self.lines.iter().find(|line| line.names.contains(&text))
    }
}

/// Whether `character` separates the words of a hosts-file line.
///
/// `glibc` splits a line by the white space of the C locale (`isspace`): a space, a tab, a vertical
/// tab, a form feed or a carriage return. The characters that Unicode calls white space (no-break
/// space, U+0085, U+2028, U+3000) are none, and `char::is_ascii_whitespace` is no stand-in: it
/// leaves out the vertical tab.
const fn is_hosts_space(character: char) -> bool {
    matches!(character, ' ' | '\t'..='\r')
}

/// Every byte of `source` up to `bound`.
///
/// # Errors
///
/// Returns the error of a read that fails, and an error of kind [`io::ErrorKind::InvalidData`]
/// when `source` is longer than `bound`.
fn read_bounded(source: impl io::Read, bound: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let _read: usize = source
        .take(bound.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).is_ok_and(|length| length > bound) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the hosts file is larger than the bound",
        ));
    }
    Ok(bytes)
}

/// What one `expand` reads: the hosts table and the resolver, each made by its first use.
///
/// A call needs neither of them when no lookup has use for them: a host that the table lists, an IP
/// literal that `rdns` does not look up and a name that forms no DNS name (the resolver also
/// answers some lookups from its own zones, with no packet on the network, and is built for them).
/// The table is read and parsed whole (a block list of 5 MB takes 50 to 110 ms in a release build),
/// and the system resolver reads the system's DNS configuration, which can fail (the `# Errors` of
/// [`CanonicalizationPolicy::expand`]), so a call that needs only the table must not pay for the
/// resolver, nor a call that needs neither pay for the table. Each is made at most once per call,
/// and the table before the resolver: a question is sent only after the table has had its say.
struct Sources<H, R> {
    /// Reads the table; `None` once the read has been started.
    table: Option<H>,
    /// The table: empty until the read of `table` has ended.
    hosts: HostsTable,
    /// Builds the resolver.
    build: R,
    /// The resolver, once built.
    resolver: Option<TokioResolver>,
}

impl<H, R> Sources<H, R>
where
    H: FnOnce() -> HostsTable + Send + 'static,
    R: Fn() -> Result<TokioResolver, Error>,
{
    /// The sources of one call, none made yet.
    const fn new(table: H, build: R) -> Self {
        Self {
            table: Some(table),
            hosts: HostsTable { lines: Vec::new() },
            build,
            resolver: None,
        }
    }

    /// The hosts table, read by the first call.
    ///
    /// The read and the parse run on the blocking pool of the Tokio runtime that polls the call
    /// (`RUST_GUIDELINES.md` section 5): a file of the bound (16 MiB) takes about 0.25 s, which
    /// would stall every other task of the worker. The lookups in the table and its drop still run
    /// on the polling thread ([`CanonicalizationPolicy::expand`] gives the figures). A call polled
    /// with no runtime, which can still be answered by the table alone, reads on the polling
    /// thread. A read that the pool does not complete (its task panicked, or a shutdown of the
    /// runtime cancelled it while it still waited in the queue of the pool) is an empty table, as a
    /// file that cannot be read is, and every lookup then goes to DNS. A read that has started runs
    /// to its end: dropping the runtime waits for it, `shutdown_background` returns without it,
    /// and `shutdown_timeout` waits for it at most for its duration; a read that outlives the
    /// return keeps its permit until it ends. When the OS
    /// refuses the pool a new thread, `spawn_blocking` panics (`OS can't spawn worker thread`,
    /// tokio 1.54.1 `runtime/blocking/pool.rs:385-386`) only where the pool has no thread at that
    /// moment (none started yet, or all ended after their keep-alive) or the refusal is not a
    /// temporary one (`WouldBlock`, `:488-499` and `:752-754`); it also panics when the runtime's
    /// thread-name callback (`thread_name_fn`, `:514`) panics as the pool starts a thread. The call
    /// catches any panic of the spawn and reads on the polling thread, as it does with no runtime,
    /// unless a thread of the pool has already taken the read from the queue, whose table the call
    /// then answers ([`table_on_pool`]), so no panic reaches the caller (a build with
    /// `panic = "abort"` cannot catch it, as no panic can be caught there; the default panic hook
    /// still prints its message). Where the pool has a thread at that moment and the refusal is
    /// temporary, nothing panics: the read waits in the queue of the pool until a thread of the
    /// pool is free.
    ///
    /// At most [`MAX_HOSTS_READS`] reads of the hosts file for calls polled in a runtime run at
    /// once in the process, whatever the number of calls and of runtimes: a call that has to read
    /// waits for one of the permits of [`HOSTS_READS`] before it asks the pool for a thread, and
    /// the permit stays with the read until it has ended ([`table_on_pool`]). A call whose pool has
    /// no free thread (as [`HOSTS_READS`] says: none idle and `max_blocking_threads` of them
    /// running) holds its permit while its read waits in the queue of that pool, so the calls of
    /// other runtimes can wait for that pool too. A call made through `Handle::block_on` on a
    /// thread of that pool, while every other thread of the pool is busy and the pool already runs
    /// `max_blocking_threads` threads, waits for itself: its read waits in the queue, with its
    /// permit, until another thread of the pool is free, and where none ever is, the call never
    /// ends; a pool that runs fewer threads than its `max_blocking_threads` starts another thread
    /// for the read where the OS gives it one, and the call ends. A call polled with no runtime
    /// reads on its own thread, which bounds it, and takes no permit and is not counted, so it is
    /// never made to wait.
    ///
    /// # Cancel safety
    ///
    /// cancel-safe for the call that owns the sources: the table is state-free, so a call dropped
    /// while the read runs leaves no state behind and the result of the read is discarded. The
    /// reader is taken before it runs, so a `Sources` that outlived a dropped `hosts` future would
    /// hold an empty table; no caller does that, because one `expand_with_hosts` makes its sources
    /// and drops them with its own future. Waiting for a permit is cancel-safe, a call dropped
    /// while its read waits in the queue of the pool takes the read back and gives the permit back
    /// (it leaves one empty task in the queue of the pool until a thread of the pool is free, so
    /// calls that are dropped and retried while the pool stays busy grow that queue without bound),
    /// and a call dropped while its read runs on the pool leaves the permit with the read, which
    /// gives it back when it has ended, so the bound holds under cancellation too.
    async fn hosts(&mut self) -> &HostsTable {
        if let Some(read) = self.table.take() {
            self.hosts = match Handle::try_current() {
                Ok(runtime) => {
                    table_on_pool(&HOSTS_READS, read, |work| runtime.spawn_blocking(work)).await
                }
                Err(_outside) => read(),
            };
        }
        &self.hosts
    }

    /// The resolver, built by the first call.
    ///
    /// # Errors
    ///
    /// Returns the error of the builder when it fails; the resolver is then not made, and the
    /// caller ends the lookup with the error.
    fn resolver(&mut self) -> Result<&TokioResolver, Error> {
        match &mut self.resolver {
            Some(resolver) => Ok(resolver),
            empty => Ok(empty.insert((self.build)()?)),
        }
    }
}

/// What the blocking pool is asked to run: the read, if no one has taken it, whose table it sends
/// to the call.
type Work = Box<dyn FnOnce() + Send>;

/// The reader of one call and the permit that bounds it: they travel together.
struct Read<H> {
    /// The permit of [`HOSTS_READS`], held until the read has ended, or until its call is dropped
    /// before a thread of the pool has taken the read ([`Reclaim`]); `None` only when the
    /// semaphore has been closed, which nothing does.
    permit: Option<SemaphorePermit<'static>>,
    /// Makes the table.
    reader: H,
}

impl<H> Read<H>
where
    H: FnOnce() -> HostsTable,
{
    /// The table, and then the permit given back: it is held while the reader runs, and also when
    /// the reader unwinds.
    fn run(self) -> HostsTable {
        let table = (self.reader)();
        drop(self.permit);
        table
    }
}

/// The slot of the read of one call, held by that call.
///
/// Its drop takes back a read that no thread of the pool has taken, so that the permit of a call
/// that is dropped while its read waits in the queue of the pool is given back at once, and the
/// queued work finds nothing and reads nothing (it stays in the queue until a thread of the pool
/// takes it). A read that a thread of the pool has taken is no longer in the slot and keeps its
/// permit until it has ended.
struct Reclaim<H>(Arc<Mutex<Option<Read<H>>>>);

// Drop audit: the lock is held for one `Option::take` (the work of the pool holds it no longer),
// and what is taken, the reader closure and the permit, is dropped with no I/O and no wait; a
// poisoned lock is read as it is, so nothing panics.
impl<H> Drop for Reclaim<H> {
    fn drop(&mut self) {
        drop(take(&self.0));
    }
}

/// The read, once, out of `slot`; `None` when another holder of the slot took it first.
fn take<T>(slot: &Mutex<Option<T>>) -> Option<T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner).take()
}

/// The table that `reader` makes, on the pool that `spawn` hands the work to, under the bound of
/// `reads`.
///
/// When the spawn panics, because the OS refuses the pool a thread (where the pool has no thread at
/// that moment, none started yet or all ended after their keep-alive, or the refusal is not
/// temporary) or for another reason (a panic of the runtime's thread-name callback), the table is
/// made on the polling thread instead, unless a thread of the pool has taken the queued read first,
/// whose table is then the answer; where the pool has a thread at that moment, a temporary refusal
/// does not panic and the read waits in the queue of the pool for that thread. At most
/// [`MAX_HOSTS_READS`] of the reads that `reads` counts run at once. The permit is taken BEFORE the
/// pool is asked for a thread, so a burst of calls waits on the semaphore and holds no thread of
/// the pool (512 at most, shared with every other user of `spawn_blocking`), and it travels with
/// the read: it is released by the code that ran the reader, when the reader has ended. A permit
/// held by the future of the call would be released at its drop while the closure that the pool
/// runs went on, so a call that is dropped mid-read would make the bound false. A read that waits
/// in the queue of a pool with no free thread (as [`HOSTS_READS`] says) holds its permit while it
/// waits, so the reads of other runtimes can wait for that pool. When the caller blocks a thread of
/// that same pool (`Handle::block_on` in a `spawn_blocking` task) while every other thread of the
/// pool is busy and the pool already runs `max_blocking_threads` threads, the read waits in the
/// queue until another thread of the pool is free, and where none ever is, the call never ends and
/// never gives its permit back; a pool that runs fewer threads than its `max_blocking_threads`
/// starts another thread for the read where the OS gives it one, and the call ends.
///
/// `spawn_blocking` of tokio 1.54.1 panics when the OS refuses the pool a thread and the pool has
/// no thread or the refusal is not a temporary one (`OS can't spawn worker thread`,
/// `runtime/blocking/pool.rs:381-388` and `:488-499`), and when the runtime's thread-name callback
/// panics as the pool starts a thread (`:514`), and it does so after the task has been put in the
/// queue of the pool, where it stays and runs when a thread of the pool becomes free. So the reader
/// and its permit are not given to the pool: they stay in a slot that the pool's work empties when
/// it runs, and the call empties when the spawn panicked, whichever comes first runs the reader and
/// the other finds nothing (the queued work then neither reads nor holds a permit). The work sends
/// the table it read to the call through a channel whose sender only the work holds, and the call
/// waits for it after a spawn that returned, and after a spawn that panicked when it finds the slot
/// empty: a thread of the pool has then taken the read, and its table is the answer, not an empty
/// one. That wait ends when the read ends: the work that emptied the slot is running, and it sends
/// the table when the reader returns or, when the reader unwinds, drops the sender, which ends the
/// wait with an empty table; a reader that never returns (a hosts file whose open or read blocks)
/// keeps the call waiting, as it does after a spawn that returned. A read that no thread took is
/// still in the slot and is read by the call itself, so the call never waits for a thread that may
/// never come. A read that the pool does not complete (its task panicked, or a shutdown of the
/// runtime cancelled it while it still waited in the queue of the pool, which drops the work and
/// its sender) is an empty table. A read that has started runs to its end: dropping the runtime
/// waits for it (tokio joins the threads of the pool), `shutdown_background` returns without it,
/// and `shutdown_timeout` waits for it at most for its duration; a read that outlives the return
/// keeps its permit until it ends.
///
/// # Cancel safety
///
/// cancel-safe: a call dropped while it waits for the permit holds none; a call dropped while its
/// read waits in the queue of the pool takes the read back from the slot, which gives the permit
/// back, and the queued work then reads nothing but stays in the queue of the pool until a thread
/// of the pool is free, one empty task for each such call, without bound; a call dropped after a
/// thread of the pool has taken the read leaves the read to end on its own, with its permit.
async fn table_on_pool<H, S>(reads: &'static Semaphore, reader: H, spawn: S) -> HostsTable
where
    H: FnOnce() -> HostsTable + Send + 'static,
    S: FnOnce(Work) -> JoinHandle<()>,
{
    let permit = reads.acquire().await.ok();
    let slot = Reclaim(Arc::new(Mutex::new(Some(Read { permit, reader }))));
    let pooled = Arc::clone(&slot.0);
    let (sender, table) = oneshot::channel();
    let work: Work = Box::new(move || {
        if let Some(read) = take(&pooled) {
            let _unwaited = sender.send(read.run());
        }
    });
    match catch_unwind(AssertUnwindSafe(|| spawn(work))) {
        Ok(_detached) => table.await.unwrap_or_default(),
        Err(_refused) => match take(&slot.0) {
            Some(read) => read.run(),
            None => table.await.unwrap_or_default(),
        },
    }
}

/// The host name of the reverse lookup of `ip` (MIT `getnameinfo`, `sn2princ.c:110-118`).
///
/// An address that `hosts` lists is named by the first name of the first line that lists it, as
/// `getnameinfo` of `glibc` names it; any other address by the resolver, with the first record of
/// the server's answer. `glibc` reads an IPv4-mapped IPv6 address and an IPv4-compatible one
/// (`::10.0.0.4`, not `::1`) as the IPv4 address they hold, so the resolver is asked for that
/// address (`in-addr.arpa`, not `ip6.arpa`: [`asked_address`]), and it names `::` by nothing: no
/// line, no question. The name chosen decides: a name that is no host name gives none, and no
/// other name is taken, as `getnameinfo` of `glibc` does for a DNS answer. For a hosts-table name
/// `glibc` gives the first name of the line whatever it is (`10.0.0.13 *.wild.example plain`
/// gives `*.wild.example`), so this refusal is stricter.
///
/// # Errors
///
/// Returns the error of [`Sources::resolver`] when the question has to be sent and the resolver
/// cannot be built; an address that `sources` lists, and `::`, are named with no resolver.
///
/// # Cancel safety
///
/// cancel-safe: a DNS lookup changes no state.
async fn reverse_name<H, R>(
    sources: &mut Sources<H, R>,
    ip: IpAddr,
) -> Result<Option<String>, Error>
where
    H: FnOnce() -> HostsTable + Send + 'static,
    R: Fn() -> Result<TokioResolver, Error>,
{
    if ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
        return Ok(None);
    }
    if let Some(line) = sources.hosts().await.hosts_name(ip) {
        return Ok(line.name());
    }
    let resolver = sources.resolver()?;
    let Ok(reverse) = resolver.reverse_lookup(asked_address(ip)).await else {
        return Ok(None);
    };
    Ok(ptr_names(reverse.answers()).next().and_then(host_text))
}

/// The address that the PTR question of `ip` is asked for: the IPv4 address of a mapped address
/// and of a compatible one, any other address as it is.
///
/// `_nss_dns_gethostbyaddr2_r` of `glibc` (`dns-host.c:488-526`) unmaps `::ffff:a.b.c.d` and
/// `::a.b.c.d` before the question and asks `in-addr.arpa`, except for `::0.0.0.1`, which is
/// `::1` and stays `ip6.arpa`. `Ipv6Addr::to_ipv4` reads both forms (and gives `0.0.0.1` for
/// `::1`, which is kept out here). `::` is refused before any question ([`reverse_name`]).
fn asked_address(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if v6 != Ipv6Addr::LOCALHOST => v6.to_ipv4().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) | IpAddr::V6(_) => ip,
    }
}

/// The answer of the forward lookup of a host.
struct Forward {
    /// The first address of the answer, which the reverse lookup names.
    address: Option<IpAddr>,
    /// The canonical name, when it is a host name.
    name: Option<String>,
}

/// The forward lookup of `host` (MIT `getaddrinfo` with `AI_CANONNAME`, `sn2princ.c:101-108`),
/// or `None` when nothing answers; `owner` is the DNS name of `host`.
///
/// The hosts table answers before DNS is asked, as the `files` source of `getaddrinfo` does: the
/// first line that lists `host` gives its address and its canonical name, the first name of that
/// line. Any other host is looked up by DNS, and its canonical name is the name of the first
/// address record.
///
/// # Errors
///
/// Returns the error of [`Sources::resolver`] when the question has to be sent and the resolver
/// cannot be built; a host that `sources` lists is answered with no resolver.
///
/// # Cancel safety
///
/// cancel-safe: a DNS lookup changes no state.
async fn forward<H, R>(
    sources: &mut Sources<H, R>,
    (host, owner): (&str, rr::Name),
) -> Result<Option<Forward>, Error>
where
    H: FnOnce() -> HostsTable + Send + 'static,
    R: Fn() -> Result<TokioResolver, Error>,
{
    if let Some(line) = sources.hosts().await.hosts_address(host) {
        return Ok(Some(Forward {
            address: Some(line.address),
            name: line.name(),
        }));
    }
    let resolver = sources.resolver()?;
    let Ok(lookup) = resolver.lookup_ip(owner).await else {
        return Ok(None);
    };
    let name = lookup
        .as_lookup()
        .answers()
        .iter()
        .find(|record| matches!(record.data, rr::RData::A(_) | rr::RData::AAAA(_)))
        .and_then(|record| host_text(&record.name));
    Ok(Some(Forward {
        address: lookup.iter().next(),
        name,
    }))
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
    /// name.
    ///
    /// The system hosts file answers before DNS is asked, as the `files` source of `getaddrinfo`
    /// does. This crate reads it at most once per call, by the first lookup that consults it (an IP
    /// literal that `rdns` does not look up and a name that forms no DNS name read nothing), by the
    /// byte classes of `glibc`, and keeps its lines in file order: a line ends at its first NUL or
    /// `#`, words are split by the white space of the C locale only (a space, a tab, a vertical
    /// tab, a form feed and a carriage return, not a no-break space or U+3000), and names are
    /// folded to lower case by ASCII only (the Kelvin sign is no `k`). The read of the file (at
    /// most 16 MiB) and its parse run on the blocking pool of the Tokio runtime that polls the
    /// call; the lookup in the parsed table and its drop still run on the polling thread (9 to 15
    /// ms for a file of 5 MiB and 32 to 45 ms for one of 16 MiB in a release build), so a large
    /// file stalls the other tasks of the worker for that long, not for the whole read. At most 4
    /// reads of the file by calls polled in a Tokio runtime run at once in a process: a further
    /// call waits for a permit before it asks the pool for a thread, and a permit stays with its
    /// read until the read ends, also when its call is dropped while the read runs, so 4 reads that
    /// never end (a hosts file whose open or read blocks) make every later call polled in a runtime
    /// that has to read the file wait. A call whose runtime's blocking pool has no free thread
    /// (none of its threads is idle and it already runs `max_blocking_threads` of them, so that it
    /// queues the read instead of starting a thread) holds its permit while its read waits in the
    /// queue of that pool, so the calls of other runtimes can wait for that pool too, and a call
    /// dropped before a thread of the pool has taken its read gives its permit back at once, and
    /// that read is not made, but such a call leaves one empty task in the queue of that pool until
    /// a thread of the pool is free (about 500 bytes, measured in a debug build on Linux), so a
    /// caller that drops and retries calls while the pool stays busy grows that queue without
    /// bound. A call made through `Handle::block_on` on a thread of the blocking pool of the
    /// runtime that polls it (in a `spawn_blocking` task, for example), while every other thread of
    /// that pool is busy and the pool already runs `max_blocking_threads` threads, waits for
    /// itself: its read waits in the queue, with its permit, until another thread of the pool is
    /// free, and where none ever is (a pool of one thread, as `max_blocking_threads(1)` makes it,
    /// or one whose other threads, up to its `max_blocking_threads`, never end), the call never
    /// ends and holds one of the 4 permits for ever, so 4 such calls make every later call polled
    /// in a runtime that has to read the file wait; a pool that runs fewer threads than its
    /// `max_blocking_threads` starts another thread for the read where the OS gives it one, and
    /// the call ends. Where the OS refuses the pool a thread while the pool has no thread at that
    /// moment (none started yet, or all ended after their keep-alive), or for a reason that is not
    /// temporary, the spawn panics; the call catches any panic of the spawn, that one and a panic
    /// of the runtime's own thread-name callback (`thread_name_fn`, called when the pool starts a
    /// thread), and reads the file on the polling thread, unless a thread of the pool has already
    /// taken the read from the queue, whose table the call then answers (the default panic hook
    /// still prints the message of that panic, and a build that aborts on a panic cannot catch it);
    /// where the pool has a thread at that moment, a temporary refusal panics nothing and the read
    /// waits in the queue of the pool until that thread is free. A call polled outside a Tokio
    /// runtime reads the file on the polling thread and takes no permit, and a read that the pool
    /// does not complete is an empty table. A shutdown of the runtime cancels a read that still
    /// waits in the queue of the pool, whose permit is then given back, and a read that has started
    /// runs to its end: dropping the runtime waits for it, so a read that never ends makes the drop
    /// of the runtime never end, `shutdown_background` returns without it, and `shutdown_timeout`
    /// waits for it at most for its duration; a read that outlives the return keeps its permit
    /// until it ends. A host that it lists is named by the first name of
    /// the first line that lists it and, with `rdns`, by the first name of the first line that
    /// lists the address of that line; an address that it lists is named, with `rdns`, by the first
    /// name of the first line that lists the address, not by a PTR question; and no DNS question is
    /// sent for either. The resolver is made by the first lookup that has use for it, so a call
    /// that has no use for the resolver builds none and cannot fail for want of one: where the
    /// system resolver cannot be built (on Linux, where `/etc/resolv.conf` is missing or lists no
    /// name server), a host that the hosts file lists, an address that it lists, an IP literal that
    /// `rdns` does not look up (and `::`, which is named by nothing) and a name that forms no DNS
    /// name are still answered, and a lookup that has use for the resolver, whether DNS or the
    /// resolver's own zones (below) answer it, ends with `Error::DnsResolverConfig`. An IPv4-mapped
    /// IPv6 address and the IPv4 address that it maps are one address in the file, and for an IPv4
    /// address a `::1` line (in any spelling of `::1`) also lists `127.0.0.1`, as `glibc` reads a
    /// line for the family of the query; the rule is one way, so a `127.0.0.1` line does not list
    /// `::1`, nor a `::1` line `::ffff:127.0.0.1`; an IPv4-compatible address (`::10.0.0.4`) is an
    /// address of its own in the file. The PTR question for an address that the file does not list
    /// is asked for the IPv4 address of a mapped address and of an IPv4-compatible one other than
    /// `::1` (`::ffff:10.0.0.1`, `::10.0.0.4`: `in-addr.arpa`, never `ip6.arpa`), as `glibc` asks
    /// it; `::` is named by nothing: no line and no question. A first name that is no host name
    /// leaves the host as it is, and so does a CNAME target or a PTR name of a DNS answer that is
    /// none. A name is a host name when no label is empty or holds a byte other than a letter, a
    /// digit, a hyphen or an underscore, and the first label does not start with a hyphen: `glibc`
    /// refuses the same DNS names (`res_hnok`), and it gives a hosts-table name whatever it is. A
    /// hosts-table name must also have no label that starts with a hyphen: it is read by the rule
    /// that forms the names this crate asks. Any other address is named by the first PTR record of
    /// the DNS answer. `getaddrinfo` and `getnameinfo` of `glibc` give the same names for a listed
    /// address on the stock hosts files of Debian, Ubuntu, RHEL, Alpine, FreeBSD, SUSE, Docker,
    /// Kubernetes, WSL and cloud-init and on the file of the Gentoo handbook, and for a listed host
    /// on all of them except the cloud-init SUSE template, which lists `localhost` under
    /// `127.0.0.1` and `::1`; and they compare a host written with its root dot (`kdc.`) as text,
    /// so that it finds no entry, as here. A host of more than 253 bytes of text (the root dot not
    /// counted) is never looked up, and a host of 253 bytes written with its root dot is, as for
    /// `glibc`; the bytes are those of the UTF-8 text, not the characters of the host and not the
    /// wire bytes of its DNS name after IDNA, so a host of 95 characters (90 CJK characters and 5
    /// dots: 275 bytes of text) is never looked up even when its DNS name is under 255 wire bytes
    /// (215 for the one measured), and a non-ASCII host of at most 253 bytes is looked up in its
    /// `xn--` form, for which `glibc` sends no question. The names differ where
    ///
    /// - the file lists a host under several addresses: this takes the first line of the file,
    ///   `glibc` sorts the addresses by RFC 6724 and takes the first, `::1` before `127.0.0.1` on
    ///   the host measured, which with `rdns` can name the host by another line;
    /// - a name has several address records: this names it by the first address of the resolver's
    ///   answer (AAAA before A, then the order of the answer) and, with `rdns`, asks the PTR
    ///   question of that address, `glibc` sorts the addresses by RFC 6724 (an address with no
    ///   route last, then the longest matching prefix) and names the host by the first, so with
    ///   `rdns` the PTR question can be about another address;
    /// - the first line of the file starts with a byte-order mark: this reads it, `glibc` does not;
    /// - a host name is purely numeric (`456`): `glibc` reads it as an address;
    /// - the first name of a line is no host name (`10.0.0.13 *.wild.example plain`, a first name
    ///   that holds a backslash, a first name with a label that starts with a hyphen): `glibc`
    ///   gives its bytes, this leaves the host as it is;
    /// - a line lists an address without a name: `glibc` names the address by the empty name with
    ///   `rdns`, this ignores the line;
    /// - a name holds non-ASCII text: it is named as the resolver's name type maps it, in its
    ///   `xn--` form or in ASCII where the mapping gives ASCII, as for the Kelvin sign U+212A,
    ///   which gives `k`, where `glibc` gives the bytes;
    /// - the host forms no DNS name (for example a label that starts with a hyphen): it is never
    ///   looked up, so the file is not consulted for it;
    /// - a CNAME target or a PTR name is the root: `glibc` gives the root name `.`, which MIT's
    ///   trailing-dot removal turns into the empty name (`sn2princ.c:139-143`), and this leaves the
    ///   host or the address as it is;
    /// - a loopback address that the file does not list (127/8, `::1`, and the mapped and
    ///   compatible forms of a 127/8 address) or a host that is `localhost` or below `.localhost`
    ///   and is not listed (`localhost.`, `foo.localhost`) is looked up with `rdns`: the resolver's
    ///   own special-use zones (RFC 6761) answer it from the resolver, with no packet on the
    ///   network, whatever the file says (the resolver is still built, for a host with or without
    ///   `rdns`, so this ends with `Error::DnsResolverConfig` where none can be built): the address
    ///   is named `localhost` (`127.0.0.2`) and the host by the file's name for `::1`, the first
    ///   address of the zone's answer (`localhost` on the Debian file, `ip6-localhost` on the
    ///   Ubuntu and WSL files, the host's own name on a cloud-init file whose `::1` line starts
    ///   with it), where `glibc` keeps the address or the host or asks DNS;
    /// - the file cannot be read, is not UTF-8 or is larger than 16 MiB: this takes an empty table
    ///   (a Latin-1 comment is enough to make a file not UTF-8, and `glibc` reads such a file), and
    ///   every lookup goes to DNS;
    /// - the order of the sources is fixed, the file and then DNS: `getaddrinfo` takes it from
    ///   `/etc/nsswitch.conf` (`hosts: dns` ignores the file), and `host.conf` and `HOSTALIASES`
    ///   are not read.
    ///
    /// The DNS questions of `CanonicalizationPolicy::expand` (and so of `candidates` and `acquire`)
    /// go to the explicit DNS server of the `Tokio` transport that is passed
    /// (`Tokio::with_dns_server`) when one is set, and to the system's name servers when it is not.
    /// The resolver of the discovery of servers (URI and SRV records) reads the file too, without a
    /// bound, and takes an empty table when it cannot read it or it is not UTF-8, but only with an
    /// explicit DNS server (`Tokio::with_dns_server`), where it looks the targets of the records up
    /// through it, and not on Windows, where it reads none; no other lookup of this crate reads it
    /// (a TXT lookup of a realm, discovery with the system resolver).
    ///
    /// The `qualify_shortname` suffix goes only to a one-label name that no lookup
    /// answered: a lookup that failed, or one never made (a name that is too long or forms
    /// no DNS name). A lookup that returned, whatever the name it gave, a host that the hosts
    /// file lists and an IP literal are answers and are not qualified (`sn2princ.c:104-108,123`).
    /// An IP literal is what [`IpAddr`] parses. The numeric forms that `inet_aton` also accepts
    /// (`2130706433`, `0x7f000001`, `127.1`) are looked up as names, and an IPv6 literal with a
    /// zone (`fe80::1%eth0`) forms no DNS name and is not looked up; neither is an answer, so a
    /// one-label one may be qualified and a numeric form does not get the reverse name of its
    /// address, where MIT's `getaddrinfo` answers the numeric forms, and a zone literal whose
    /// interface exists (`fe80::1%lo`), as numeric.
    ///
    /// A call that is polled outside a Tokio runtime is answered on its first poll when the table
    /// or the resolver's own zones answer it (a listed host, an IP literal that `rdns` does not
    /// look up, `::`, a name that forms no DNS name, an unlisted loopback address, `localhost.`).
    /// A lookup that has to send a DNS question panics there with `there is no reactor running,
    /// must be called from the context of a Tokio 1.x runtime`, raised when the resolver spawns the
    /// background task of its UDP connection (`tokio::spawn`), with the system resolver and with an
    /// explicit DNS server alike.
    ///
    /// # Security
    ///
    /// The answer is DNS data: it names the service principal to ask a KDC for
    /// and authenticates nothing. `dns_canonicalize_hostname = false` removes the
    /// reliance on DNS.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DnsResolverConfig`] when a lookup has use for the resolver of `transport`
    /// and it cannot be built (the system resolver reads `/etc/resolv.conf` on Unix systems other
    /// than Apple's and Android, the System Configuration store on Apple systems, the active
    /// network's link properties on Android, and on Windows the adapters plus the computer's search
    /// list and domain, and cannot be built when that configuration cannot be read, when the file
    /// lists no name server or the store has no list of name servers or lists one that is no IP
    /// address, or when the last `search` or `domain` directive of the file, a search domain of the
    /// store or the computer's search list or domain on Windows holds a name that the resolver
    /// refuses as a DNS name); no other failure is reported. The resolver is built by the first
    /// lookup that has use for it, so a call that has no use for the resolver builds none and
    /// cannot fail: a host that the hosts table lists, an address that it lists (with `rdns`), an
    /// IP literal that `rdns` does not look up (`rdns` off, or `::`, which is named by nothing) and
    /// a name that forms no DNS name. A lookup that the resolver answers from its own special-use
    /// zones (an unlisted loopback address, `localhost.`, `foo.localhost`) sends no packet but has
    /// use for it: the resolver is built, and the call fails where none can be built.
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
        if !use_dns || host.strip_suffix('.').unwrap_or(host).len() > MAX_HOST_BYTES {
            return Ok(self.expand_without_dns(host));
        }
        self.expand_with_hosts(host, HostsTable::system_reader(), || {
            expand_resolver(transport)
        })
        .await
    }

    /// [`Self::expand`] with DNS, over the hosts table that `table` reads and the resolver that
    /// `build` makes.
    ///
    /// Each is made at its first use, at most once: see [`Sources`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::DnsResolverConfig`] when `build` fails, and only when a lookup needs the
    /// resolver ([`Self::expand`] says which do).
    ///
    /// # Cancel safety
    ///
    /// cancel-safe: DNS lookups change no state.
    async fn expand_with_hosts(
        &self,
        host: &str,
        table: impl FnOnce() -> HostsTable + Send + 'static,
        build: impl Fn() -> Result<TokioResolver, Error>,
    ) -> Result<String, Error> {
        // The table is the only hosts source: the resolver's own copy of the file would answer a
        // host that the table does not list (a host written with its root dot) and name it by the
        // address that the table lists.
        let mut sources = Sources::new(table, build);
        let mut canonical = host.to_owned();
        let mut address = host.parse::<IpAddr>().ok();
        // MIT qualifies a one-label name only when `getaddrinfo` gave no answer
        // (`sn2princ.c:104-108,123`): a hosts-table entry, an address literal and an
        // answer whose name is refused are answers.
        let mut answered = address.is_some();
        if address.is_none()
            && let Ok(owner) = owner_name(host)
            && let Some(found) = forward(&mut sources, (host, owner)).await?
        {
            answered = true;
            address = found.address;
            if let Some(name) = found.name {
                canonical = name;
            }
        }
        if self.reverse
            && let Some(ip) = address
            && let Some(name) = reverse_name(&mut sources, ip).await?
        {
            canonical = name;
        }
        Ok(self.finish(host, &canonical, answered))
    }

    /// The distinct canonical names of `host` in the order to try them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DnsResolverConfig`] when a name made with DNS needs a resolver that
    /// cannot be built, as [`Self::expand`] describes; the name made without DNS never fails, so a
    /// policy that uses no DNS (`dns_canonicalize_hostname = false`) never returns an error.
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
    /// The error of the last `attempt`, [`Error::DnsResolverConfig`] when a name made with DNS
    /// needs a resolver that cannot be built ([`Self::expand`] says which lookups need one), and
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
    /// `answered` is whether a lookup answered for `host` (a DNS answer, a hosts-table entry or
    /// an address literal): MIT adds the suffix of `qualify_shortname` only to a one-label name
    /// that no lookup answered, however the answer's name is judged.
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
    use alloc::sync::Arc;
    use core::{
        cell::RefCell,
        error::Error,
        future,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        pin::{Pin, pin},
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use std::{
        env, fs, io,
        panic::resume_unwind,
        path::PathBuf,
        process,
        sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError, mpsc},
        thread,
    };

    use hickory_resolver::proto::rr::Name;
    use tokio::{
        net::UdpSocket,
        runtime::{Builder, Handle},
        sync::{Semaphore, oneshot},
        task::JoinHandle,
        time::timeout,
    };

    #[cfg(windows)]
    use super::SYSTEM_HOSTS;
    use super::{
        CanonicalizationPolicy, HOSTS_READS, HostsLine, HostsTable, MAX_HOSTS_BYTES,
        MAX_HOSTS_READS, ResolveHosts, Sources, Work, asked_address, expand_resolver, host_text,
        read_bounded, reverse_name, table_on_pool,
    };
    use crate::{
        client::transport::Tokio,
        config::Config,
        discovery::records::{built, system_stand_in::StandIn},
        error::Client as ClientError,
    };

    /// FU-DSC-P44: a name is a host name only when every label is a letter, digit, hyphen or
    /// underscore string, the first label does not start with a hyphen, and the root is none.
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
            // The same label ending the name is judged alike, except that a hyphen at the start
            // of a label after the first is no refusal (`res_hnok` of `glibc` refuses the first
            // label only).
            let last = Name::from_labels([b"host".as_slice(), label])?;
            assert_eq!(
                host_text(&last).is_some(),
                text.is_some() || label == b"-lead",
                "last {label:?}"
            );
        }
        assert_eq!(host_text(&Name::root()), None);
        Ok(())
    }

    /// FU-DSC-P64: a label that starts with a hyphen is refused in the first label only.
    ///
    /// `res_hnok` of `glibc` refuses a name whose FIRST label starts with a hyphen, to avoid a
    /// confusion with a program option (`binary_leading_dash`, `res-name-checking.c`), and no other
    /// label: a CNAME target or a PTR name such as `a.-x.example` is a host name there.
    #[test]
    fn a_hyphen_at_the_start_of_a_label_is_refused_in_the_first_label_only()
    -> Result<(), Box<dyn Error>> {
        for (labels, text) in [
            (
                vec![b"a".as_slice(), b"-x", b"example"],
                Some("a.-x.example."),
            ),
            (vec![b"a", b"-", b"example"], Some("a.-.example.")),
            (vec![b"a", b"--x", b"-y"], Some("a.--x.-y.")),
            (vec![b"-x", b"example"], None),
            (vec![b"-", b"example"], None),
            (vec![b"--x", b"a", b"-y"], None),
            (vec![b"-"], None),
            (vec![b"x-", b"-y"], Some("x-.-y.")),
        ] {
            let name = Name::from_labels(labels.clone())?;
            assert_eq!(host_text(&name).as_deref(), text, "{labels:?}");
        }
        Ok(())
    }

    /// The line `address names...`, for the expected side of a table.
    fn line(address: &str, names: &[&str]) -> Result<HostsLine, Box<dyn Error>> {
        Ok(HostsLine {
            address: address.parse()?,
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        })
    }

    /// FU-DSC-P54 and FU-DOC-P99: a hosts file is read line by line in the syntax of the `files`
    /// source of `getaddrinfo` in `glibc`.
    ///
    /// A byte-order mark is dropped at the start of the file only, a line ends at its FIRST `#` or
    /// NUL, the words of a line are separated by the white space of the C locale and by no other
    /// character, names are lower-cased by ASCII only, and a line that has no IP address (`IpAddr`
    /// syntax: no zone, no `inet_aton` form) or no name is ignored. A purely numeric name stays a
    /// name (`glibc` reads it as an address). The lines keep the order of the file.
    #[test]
    fn a_hosts_file_is_read_line_by_line_in_the_syntax_of_glibcs_files_source()
    -> Result<(), Box<dyn Error>> {
        let rows: [(&str, Vec<HostsLine>); 25] = [
            ("10.0.0.1 a\n", vec![line("10.0.0.1", &["a"])?]),
            ("10.0.0.1 a", vec![line("10.0.0.1", &["a"])?]),
            ("\u{feff}10.0.0.1 a\n", vec![line("10.0.0.1", &["a"])?]),
            (
                "10.0.0.2 b\n\u{feff}10.0.0.1 a\n",
                vec![line("10.0.0.2", &["b"])?],
            ),
            (
                "10.0.0.1 a # b\n# 10.0.0.2 c\n10.0.0.3 d#e\n#\n10.0.0.4\t#f\n",
                vec![line("10.0.0.1", &["a"])?, line("10.0.0.3", &["d"])?],
            ),
            (
                "10.0.0.1 a # b # c\n10.0.0.2 d ## e\n10.0.0.3 f#g#h\n",
                vec![
                    line("10.0.0.1", &["a"])?,
                    line("10.0.0.2", &["d"])?,
                    line("10.0.0.3", &["f"])?,
                ],
            ),
            (
                "10.0.0.1 a\r\n10.0.0.2\tb \t c\r\n\r\n",
                vec![line("10.0.0.1", &["a"])?, line("10.0.0.2", &["b", "c"])?],
            ),
            (
                "10.0.0.1 Alpha.Example ALPHA\n",
                vec![line("10.0.0.1", &["alpha.example", "alpha"])?],
            ),
            (
                "10.0.0.256 a\n1.2.3 b\nlocalhost 10.0.0.1\n2130706433 c\nfe80::1%eth0 d\n10.0.0.9 ok\n",
                vec![line("10.0.0.9", &["ok"])?],
            ),
            ("10.0.0.1\n10.0.0.2   \n::1 # no name\n", Vec::new()),
            (
                "10.0.0.23 num.example 456 0x7f000001\n",
                vec![line("10.0.0.23", &["num.example", "456", "0x7f000001"])?],
            ),
            (
                "::1 a\n::ffff:10.0.0.1 b\n",
                vec![line("::1", &["a"])?, line("::ffff:10.0.0.1", &["b"])?],
            ),
            (
                "10.0.0.1 x\n10.0.0.1 y\n10.0.0.1 x\n",
                vec![
                    line("10.0.0.1", &["x"])?,
                    line("10.0.0.1", &["y"])?,
                    line("10.0.0.1", &["x"])?,
                ],
            ),
            (
                "10.0.0.1 a a b a\n",
                vec![line("10.0.0.1", &["a", "a", "b", "a"])?],
            ),
            ("", Vec::new()),
            // FU-DSC-P58: no-break space is no separator, as it is none for `glibc`.
            ("10.0.0.1\u{a0}kdc\n", Vec::new()),
            (
                "10.0.0.2 a\u{a0}b\n",
                vec![line("10.0.0.2", &["a\u{a0}b"])?],
            ),
            // A line is a C string: it ends at its first NUL, whatever follows.
            ("10.0.0.3 a\0b\n", vec![line("10.0.0.3", &["a"])?]),
            (
                "10.0.0.4 a\u{0}10.0.0.5 b\n10.0.0.6 c\n",
                vec![line("10.0.0.4", &["a"])?, line("10.0.0.6", &["c"])?],
            ),
            ("10.0.0.7\0 a\n\u{0}10.0.0.8 b\n", Vec::new()),
            // Vertical tab and form feed separate words as the C locale says, a carriage return too.
            (
                "10.0.0.9\u{b}a\u{c}b\rc\n",
                vec![line("10.0.0.9", &["a", "b", "c"])?],
            ),
            // Names are folded by ASCII only: the Kelvin sign is no `k`, and `\u{c9}` is no `\u{e9}`.
            (
                "10.0.0.10 \u{212a}DC KDC CAF\u{c9}\n",
                vec![line("10.0.0.10", &["\u{212a}dc", "kdc", "caf\u{c9}"])?],
            ),
            // The hash ends a line after a NUL-free word as before, and a NUL ends it before a hash.
            (
                "10.0.0.11 a\0 # b\n10.0.0.12 c#d\n",
                vec![line("10.0.0.11", &["a"])?, line("10.0.0.12", &["c"])?],
            ),
            // Every other white space of Unicode keeps the word whole (see the test of the classes).
            (
                "10.0.0.13 a\u{2028}b\u{3000}c\u{85}d \u{1680}\n",
                vec![line(
                    "10.0.0.13",
                    &["a\u{2028}b\u{3000}c\u{85}d", "\u{1680}"],
                )?],
            ),
            ("\u{85}10.0.0.14 a\n", Vec::new()),
        ];
        for (text, lines) in rows {
            assert_eq!(HostsTable::parse(text), HostsTable { lines }, "{text:?}");
        }
        Ok(())
    }

    /// FU-DSC-P58: the words of a line are separated by the white space of the C locale, and by no
    /// other character.
    ///
    /// `glibc` reads the bytes of a line with `isspace`: a space, a tab, a vertical tab, a form
    /// feed or a carriage return (the line feed ends the line). This crate reads text, so a
    /// character that Rust calls white space (no-break space, U+0085, U+2028, U+3000 ...) must not
    /// split a word, whatever the character is. The grid runs every ASCII character and every
    /// Unicode white space between an address and a name, and inside a name.
    #[test]
    fn a_hosts_file_splits_its_words_by_the_ascii_white_space_of_the_c_locale_only()
    -> Result<(), Box<dyn Error>> {
        let characters = ('\0'..='\u{7f}')
            .chain(('\u{80}'..=char::MAX).filter(|character| character.is_whitespace()))
            .chain(['\u{200b}', '\u{feff}']);
        for character in characters {
            let separates = matches!(character, ' ' | '\t' | '\u{b}' | '\u{c}' | '\r');
            let between = HostsTable::parse(&format!("10.0.0.1{character}kdc\n"));
            let listed = if separates {
                vec![line("10.0.0.1", &["kdc"])?]
            } else {
                Vec::new()
            };
            assert_eq!(
                between,
                HostsTable { lines: listed },
                "{character:?} between"
            );
            let inside = HostsTable::parse(&format!("10.0.0.2 a{character}b\n"));
            let named = if separates {
                vec![line("10.0.0.2", &["a", "b"])?]
            } else if matches!(character, '\0' | '#' | '\n') {
                vec![line("10.0.0.2", &["a"])?]
            } else {
                let word = format!("a{character}b").to_ascii_lowercase();
                vec![line("10.0.0.2", &[word.as_str()])?]
            };
            assert_eq!(inside, HostsTable { lines: named }, "{character:?} inside");
        }
        Ok(())
    }

    /// FU-DSC-P54 and FU-TST-P59: an address and a host are named by the FIRST line, in file order,
    /// that lists them, and a line names them by its FIRST name.
    ///
    /// `glibc` takes the first name of the first line that lists the address (`getnameinfo`) or the
    /// host (`getaddrinfo` with `AI_CANONNAME`). The host is compared by its lower-case text: the
    /// root dot of `kdc.` is part of the text, so it finds no entry of `kdc`. A host that two lines
    /// list under addresses of one family or of two families takes the first line, whichever family
    /// that is.
    #[test]
    fn an_address_and_a_host_are_found_in_the_first_line_that_lists_them()
    -> Result<(), Box<dyn Error>> {
        let table = HostsTable::parse(
            "10.0.0.1 kdc alpha.example.com\n\
             10.0.0.2 kdc beta.one.two.example.com\n\
             fd00::1 v6 v6.example.com\n\
             10.0.0.3 v6 v6.v4.example.com\n\
             10.0.0.4 w4 w4.example.com\n\
             fd00::2 w4 w4.v6.example.com\n\
             10.0.0.1 again\n\
             10.0.0.5 Mixed.Example LAST\n\
             10.0.0.6 other LAST\n\
             10.0.0.9 \u{212a}elvin\n\
             ::ffff:10.0.0.20 mapped\n\
             10.0.0.21 plain\n\
             ::10.0.0.22 compat\n\
             10.0.0.23 first\n\
             ::ffff:10.0.0.23 second\n\
             ::ffff:10.0.0.24 second24\n\
             10.0.0.24 first24\n",
        );
        let found = |line: Option<&HostsLine>| {
            line.map(|found| (found.address.to_string(), found.names.first().cloned()))
        };
        let expected_of = |row: Option<(&str, &str)>| {
            row.map(|(address, name)| (address.to_owned(), Some(name.to_owned())))
        };
        for (host, expected) in [
            ("kdc", Some(("10.0.0.1", "kdc"))),
            ("alpha.example.com", Some(("10.0.0.1", "kdc"))),
            ("beta.one.two.example.com", Some(("10.0.0.2", "kdc"))),
            ("v6", Some(("fd00::1", "v6"))),
            ("v6.v4.example.com", Some(("10.0.0.3", "v6"))),
            ("w4", Some(("10.0.0.4", "w4"))),
            ("w4.v6.example.com", Some(("fd00::2", "w4"))),
            ("again", Some(("10.0.0.1", "again"))),
            ("mixed.example", Some(("10.0.0.5", "mixed.example"))),
            ("MIXED.EXAMPLE", Some(("10.0.0.5", "mixed.example"))),
            ("last", Some(("10.0.0.5", "mixed.example"))),
            // The fold is ASCII only: the Kelvin sign names no `kdc`, nor a `kdc` the Kelvin sign.
            ("\u{212a}dc", None),
            ("kelvin", None),
            ("\u{212a}ELVIN", Some(("10.0.0.9", "\u{212a}elvin"))),
            ("kdc.", None),
            ("alpha.example.com.", None),
            ("alpha", None),
            ("", None),
            ("10.0.0.1", None),
        ] {
            assert_eq!(
                found(table.hosts_address(host)),
                expected_of(expected),
                "{host:?}"
            );
        }
        for (query, expected) in [
            ("10.0.0.1", Some(("10.0.0.1", "kdc"))),
            ("10.0.0.2", Some(("10.0.0.2", "kdc"))),
            ("fd00::2", Some(("fd00::2", "w4"))),
            ("10.0.0.6", Some(("10.0.0.6", "other"))),
            ("10.0.0.7", None),
            // FU-DSC-P59: `glibc` reads an IPv4-mapped IPv6 address and the IPv4 address that it
            // maps as one address, in both directions and in the order of the file, and reads an
            // IPv4-compatible address (`::10.0.0.22`) as an address of its own.
            ("::ffff:10.0.0.1", Some(("10.0.0.1", "kdc"))),
            ("::ffff:a00:1", Some(("10.0.0.1", "kdc"))),
            ("::ffff:10.0.0.7", None),
            ("10.0.0.20", Some(("::ffff:10.0.0.20", "mapped"))),
            ("::ffff:10.0.0.20", Some(("::ffff:10.0.0.20", "mapped"))),
            ("::ffff:a00:14", Some(("::ffff:10.0.0.20", "mapped"))),
            ("::ffff:10.0.0.21", Some(("10.0.0.21", "plain"))),
            ("::10.0.0.21", None),
            ("10.0.0.22", None),
            ("::10.0.0.22", Some(("::a00:16", "compat"))),
            ("::a00:16", Some(("::a00:16", "compat"))),
            ("10.0.0.23", Some(("10.0.0.23", "first"))),
            ("::ffff:10.0.0.23", Some(("10.0.0.23", "first"))),
            ("10.0.0.24", Some(("::ffff:10.0.0.24", "second24"))),
            ("::ffff:10.0.0.24", Some(("::ffff:10.0.0.24", "second24"))),
        ] {
            assert_eq!(
                found(table.hosts_name(query.parse()?)),
                expected_of(expected),
                "{query}"
            );
        }
        // The first name of the first line is the name of the line, and a later line of the same
        // address is not consulted.
        assert_eq!(
            table
                .hosts_name("10.0.0.1".parse()?)
                .and_then(HostsLine::name),
            Some("kdc".to_owned())
        );
        Ok(())
    }

    /// The file that stands for the system hosts file, and how often it was read.
    ///
    /// It is moved into the closure of [`HostsTable::system_reader`], which the blocking pool runs,
    /// so the count is an atomic that every thread adds to, not a thread-local.
    #[derive(Clone)]
    pub(super) struct Injected {
        /// The file or directory that the read opens.
        path: PathBuf,
        /// The reads made of it, by any thread.
        reads: Arc<AtomicUsize>,
    }

    impl Injected {
        /// The table of the file, counting the read.
        pub(super) fn table(&self) -> HostsTable {
            let _before = self.reads.fetch_add(1, Ordering::SeqCst);
            HostsTable::from_path(&self.path)
        }
    }

    std::thread_local! {
        /// The file that stands for the system hosts file on this thread.
        static SYSTEM_FILE: RefCell<Option<Injected>> = const { RefCell::new(None) };
    }

    /// The file that stands for the system hosts file on this thread, if a test injected one.
    pub(super) fn injected() -> Option<Injected> {
        SYSTEM_FILE.with(|cell| cell.borrow().clone())
    }

    /// The table of the system hosts file as `expand` reads it: the file this thread injected, or
    /// the machine's.
    fn system_table() -> HostsTable {
        HostsTable::system_reader()()
    }

    /// A path that stands for the system hosts file on this thread until it is dropped.
    ///
    /// `expand` reads the table itself, and the machine's file must not decide a test, so a test
    /// that runs the real read on a file of its own injects the path here; no test changes the
    /// system file or the environment.
    struct SystemFile {
        /// The file or directory that the read opens.
        path: PathBuf,
        /// Whether the file was written for this test and is removed when it is dropped.
        owned: bool,
        /// The reads of the file made so far, by any thread.
        reads: Arc<AtomicUsize>,
    }

    impl SystemFile {
        /// A file of `contents`, written for this test, that stands for the system hosts file.
        fn with(contents: &[u8]) -> io::Result<Self> {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = env::temp_dir().join(format!(
                "rskrb5-hosts-{}-{}",
                process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            fs::write(&path, contents)?;
            Ok(Self::stand_in(path, true))
        }

        /// An existing path, which is never removed, as the system hosts file.
        fn at(path: PathBuf) -> Self {
            Self::stand_in(path, false)
        }

        /// Inject `path` on this thread.
        fn stand_in(path: PathBuf, owned: bool) -> Self {
            let reads = Arc::new(AtomicUsize::new(0));
            let injected = Injected {
                path: path.clone(),
                reads: Arc::clone(&reads),
            };
            SYSTEM_FILE.with(|cell| *cell.borrow_mut() = Some(injected));
            Self { path, owned, reads }
        }

        /// How often the file was read so far.
        fn opens(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
    }

    impl Drop for SystemFile {
        fn drop(&mut self) {
            SYSTEM_FILE.with(|cell| *cell.borrow_mut() = None);
            if self.owned {
                let _removed = fs::remove_file(&self.path);
            }
        }
    }

    /// A DNS server on a loopback UDP port that refuses every name (NXDOMAIN) and counts the
    /// questions it received.
    ///
    /// The resolver asks it over UDP, so the count is that of the questions of one `expand`, and
    /// no TCP question follows a refusal.
    struct Refusing {
        /// The address to name as the DNS server.
        address: SocketAddr,
        /// The number of datagrams received.
        received: Arc<AtomicUsize>,
        /// The task that answers.
        task: JoinHandle<()>,
    }

    impl Refusing {
        /// Bind the port and start answering.
        async fn start() -> io::Result<Self> {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let address = socket.local_addr()?;
            let received = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&received);
            let task = tokio::spawn(async move {
                let mut buffer = [0_u8; 1500];
                loop {
                    let (length, peer) = match socket.recv_from(&mut buffer).await {
                        Ok(datagram) => datagram,
                        // Windows reports an earlier reply to a closed client port on the next read.
                        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                        Err(_) => break,
                    };
                    let _count = counted.fetch_add(1, Ordering::SeqCst);
                    let Some(reply) = buffer.get_mut(..length).filter(|reply| reply.len() > 3)
                    else {
                        continue;
                    };
                    // Response, recursion available, NXDOMAIN; the question is repeated.
                    if let Some(flags) = reply.get_mut(2..4) {
                        flags.copy_from_slice(&[0x81, 0x83]);
                    }
                    let _sent = socket.send_to(reply, peer).await;
                }
            });
            Ok(Self {
                address,
                received,
                task,
            })
        }

        /// The number of questions received so far.
        fn questions(&self) -> usize {
            self.received.load(Ordering::SeqCst)
        }
    }

    impl Drop for Refusing {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// The policy of a profile with the given `[libdefaults]` lines.
    fn policy(lines: &str) -> Result<CanonicalizationPolicy, Box<dyn Error>> {
        Ok(CanonicalizationPolicy::from_config(&Config::parse(
            &format!("[libdefaults]\n{lines}\n"),
        )?))
    }

    /// `expand` over `table` with a DNS server that refuses every name, and the number of
    /// questions the server received.
    async fn expand_counting(
        table: impl FnOnce() -> HostsTable + Send + 'static,
        settings: &str,
        host: &str,
    ) -> Result<(String, usize), Box<dyn Error>> {
        let dns = Refusing::start().await?;
        let transport = Tokio::new().with_dns_server(&dns.address.to_string())?;
        let policy = policy(settings)?;
        let expanded = timeout(
            Duration::from_secs(5),
            policy.expand_with_hosts(host, table, || expand_resolver(&transport)),
        )
        .await?;
        Ok((expanded?, dns.questions()))
    }

    /// `expand` over the hosts table of `lines`; a table that answers asks no question.
    async fn expand_over(
        lines: &str,
        settings: &str,
        host: &str,
    ) -> Result<String, Box<dyn Error>> {
        let text = lines.to_owned();
        let (name, _questions) =
            expand_counting(move || HostsTable::parse(&text), settings, host).await?;
        Ok(name)
    }

    /// FU-DSC-P54: the hosts file that the Gentoo handbook prescribes names the host by its own
    /// fully qualified name, as `glibc` does, and not by the `localhost` that the line also lists.
    ///
    /// `127.0.0.1 tux.homenetwork tux localhost` and the `::1` twin start with the host's own names,
    /// so the first name of the first line that lists the host or either loopback address is
    /// `tux.homenetwork`, whatever the other names of the line are.
    #[tokio::test]
    async fn the_gentoo_handbook_hosts_file_names_the_host_by_its_fqdn()
    -> Result<(), Box<dyn Error>> {
        const GENTOO: &str = "127.0.0.1     tux.homenetwork tux localhost\n\
                              ::1           tux.homenetwork tux localhost\n";
        for rdns in ["false", "true"] {
            let settings = format!("rdns = {rdns}");
            for host in ["tux", "tux.homenetwork"] {
                assert_eq!(
                    expand_over(GENTOO, &settings, host).await?,
                    "tux.homenetwork",
                    "{host} {settings}"
                );
            }
        }
        for literal in ["127.0.0.1", "::1"] {
            assert_eq!(
                expand_counting(|| HostsTable::parse(GENTOO), "rdns = true", literal).await?,
                ("tux.homenetwork".to_owned(), 0),
                "{literal} rdns = true"
            );
            assert_eq!(
                expand_over(GENTOO, "rdns = false", literal).await?,
                literal,
                "{literal} rdns = false"
            );
        }
        Ok(())
    }

    /// FU-DSC-P50 and FU-DSC-P54: a host that the hosts table lists as an alias is named by the
    /// first name of its line, with and without `rdns`, and DNS is not asked.
    ///
    /// MIT takes `ai_canonname` of `getaddrinfo`, which `glibc` gives as the first name of the line
    /// that lists the host (`sn2princ.c:107-108`); with `rdns` it takes the name of the first line
    /// that lists the address, which is another line when an earlier line lists the same address.
    #[tokio::test]
    async fn a_host_that_the_hosts_table_lists_as_an_alias_is_named_by_the_table()
    -> Result<(), Box<dyn Error>> {
        for rdns in ["false", "true"] {
            for host in ["myhost", "MyHost", "myhost.example.com"] {
                let settings = format!("rdns = {rdns}");
                let (name, questions) = expand_counting(
                    || HostsTable::parse("10.9.9.9 myhost.example.com myhost\n"),
                    &settings,
                    host,
                )
                .await?;
                assert_eq!(
                    (name.as_str(), questions),
                    ("myhost.example.com", 0),
                    "{host} {settings}"
                );
            }
        }
        // A purely numeric host name is a name of its line (`glibc` reads it as an address).
        for rdns in ["false", "true"] {
            assert_eq!(
                expand_over(
                    "10.0.0.23 num.example 456\n",
                    &format!("rdns = {rdns}"),
                    "456"
                )
                .await?,
                "num.example",
                "rdns = {rdns}"
            );
        }
        let shared = "10.8.8.8 other\n10.8.8.8 kdc.example.com kdc\n";
        assert_eq!(
            expand_over(shared, "rdns = false", "kdc").await?,
            "kdc.example.com"
        );
        assert_eq!(expand_over(shared, "rdns = true", "kdc").await?, "other");
        Ok(())
    }

    /// FU-DSC-P50 and FU-TST-P59: the address of a listed host is that of the first line that lists
    /// it, whatever its family.
    ///
    /// The addresses name the host through `rdns`: the host then takes the name of the first line
    /// that lists that address. The hosts files of Ubuntu and WSL list `localhost` on `127.0.0.1`
    /// and `::1` under the other names `ip6-localhost ip6-loopback`.
    #[tokio::test]
    async fn the_address_of_a_listed_host_is_the_first_that_the_table_lists()
    -> Result<(), Box<dyn Error>> {
        for rdns in ["false", "true"] {
            let settings = format!("rdns = {rdns}");
            for (lines, host, expected) in [
                (
                    "127.0.0.1 localhost\n::1 ip6-localhost ip6-loopback\n",
                    "localhost",
                    "localhost",
                ),
                (
                    "10.1.1.1 dual dual.v4.example\nfd00::1 dual dual.v6.example\n",
                    "dual",
                    "dual",
                ),
                (
                    "fd00::1 dual.v6.example dual\n10.1.1.1 dual.v4.example dual\n",
                    "dual",
                    "dual.v6.example",
                ),
                (
                    "10.0.0.1 kdc alpha.example.com\n10.0.0.2 kdc beta.one.two.example.com\n",
                    "kdc",
                    "kdc",
                ),
                (
                    "10.0.0.1 alpha.example.com kdc\n10.0.0.2 beta.one.two.example.com kdc\n",
                    "kdc",
                    "alpha.example.com",
                ),
                (
                    "10.0.0.2 beta.one.two.example.com kdc\n10.0.0.1 alpha.example.com kdc\n",
                    "kdc",
                    "beta.one.two.example.com",
                ),
            ] {
                assert_eq!(
                    expand_over(lines, &settings, host).await?,
                    expected,
                    "{lines:?} {host} {settings}"
                );
            }
        }
        Ok(())
    }

    /// FU-DSC-P45 and FU-DSC-P50: a listed host is an answer that `qualify_shortname` leaves alone.
    ///
    /// A name that is no host name does not name it, and the table decides an address that it lists
    /// whatever its first name is. The line of `10.9.9.7` lists a wildcard name first: it is the
    /// name of the line, is no host name, and the later plain name is not taken instead (`glibc`
    /// would give the wildcard).
    #[tokio::test]
    async fn a_listed_host_is_an_answer_whose_refused_name_keeps_the_host()
    -> Result<(), Box<dyn Error>> {
        for rdns in ["false", "true"] {
            let settings = format!("rdns = {rdns}\nqualify_shortname = corp.example");
            for (lines, host, expected) in [
                ("10.9.9.8 solo\n", "solo", "solo"),
                ("10.9.9.7 *.wild.example plain\n", "plain", "plain"),
                ("10.9.9.6 plain2 *.wild2.example\n", "plain2", "plain2"),
            ] {
                let (name, questions) =
                    expand_counting(move || HostsTable::parse(lines), &settings, host).await?;
                assert_eq!(
                    (name.as_str(), questions),
                    (expected, 0),
                    "{host} {settings}"
                );
            }
        }
        // The table names both addresses (or refuses the name): no resolver is built.
        let transport = Tokio::new();
        let mut sources = Sources::new(
            || {
                HostsTable::parse(
                    "10.9.9.7 *.wild.example plain\n10.9.9.6 plain2 *.wild2.example\n",
                )
            },
            || expand_resolver(&transport),
        );
        assert_eq!(reverse_name(&mut sources, "10.9.9.7".parse()?).await?, None);
        assert_eq!(
            reverse_name(&mut sources, "10.9.9.6".parse()?).await?,
            Some("plain2".to_owned())
        );
        Ok(())
    }

    /// FU-DOC-P81: a host written with its root dot is compared as text, so it does not find the
    /// entry of the same name without the dot, and DNS is asked for it.
    ///
    /// `glibc` compares the text of the host with the names of the file, and `kdc.` finds nothing
    /// in it; a DNS answer for the rooted name is then the only source, as the resolver's own copy
    /// of the file does not answer in `expand`.
    #[tokio::test]
    async fn a_host_written_with_its_root_dot_is_not_found_in_the_table()
    -> Result<(), Box<dyn Error>> {
        for rdns in ["false", "true"] {
            let settings = format!("rdns = {rdns}");
            let (name, questions) = expand_counting(
                || HostsTable::parse("10.9.9.9 myhost.example.com myhost\n"),
                &settings,
                "MyHost.",
            )
            .await?;
            assert_eq!(name, "myhost", "{settings}");
            assert!(questions > 0, "{settings}: the question was not asked");
        }
        Ok(())
    }

    /// FU-TST-P53 and FU-TST-P60: a hosts file that cannot be read is an empty table, and the
    /// lookups then go to DNS.
    ///
    /// The decision is a function of the result of the read: an error of any kind, bytes that are
    /// not UTF-8 (a comment in Latin-1 is enough) and a file over the bound give an empty table,
    /// and bytes that are valid give the table of their text. A host that an unreadable file would
    /// have listed is asked of DNS, and qualified when nothing answers.
    #[tokio::test]
    async fn an_unreadable_hosts_file_is_an_empty_table_and_the_lookups_go_to_dns()
    -> Result<(), Box<dyn Error>> {
        let latin1 = b"127.0.0.1 localhost\n# caf\xe9\n10.0.0.30 kdc\n".to_vec();
        let valid = b"127.0.0.1 localhost\n# caf\xc3\xa9\n10.0.0.30 kdc\n".to_vec();
        assert_eq!(
            HostsTable::from_read(Ok(valid.clone())),
            HostsTable::parse(&String::from_utf8(valid)?)
        );
        assert_ne!(
            HostsTable::from_read(Ok(b"10.0.0.30 kdc\n".to_vec())),
            HostsTable::default()
        );
        // An empty file and a file that cannot be read give the same table, so a read error that
        // were turned into an empty file would change nothing a caller can see.
        assert_eq!(HostsTable::from_read(Ok(Vec::new())), HostsTable::default());
        for read in [
            Err(io::Error::from(io::ErrorKind::InvalidData)),
            Err(io::Error::from(io::ErrorKind::NotFound)),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            Ok(latin1),
            Ok(b"\xff".to_vec()),
            read_bounded(io::Cursor::new(b"10.0.0.30 kdc\n"), 4),
        ] {
            assert_eq!(HostsTable::from_read(read), HostsTable::default());
        }
        let (name, questions) = expand_counting(
            || HostsTable::from_read(Err(io::Error::from(io::ErrorKind::InvalidData))),
            "rdns = false\nqualify_shortname = corp.example",
            "kdc",
        )
        .await?;
        assert_eq!(name, "kdc.corp.example");
        assert!(questions > 0, "the question was not asked");
        Ok(())
    }

    /// A reader whose every read fails.
    struct Failing;

    impl io::Read for Failing {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
    }

    /// FU-DSC-P54: the read of the hosts file stops at its bound and never returns a part of a
    /// longer file, and a read that fails is an error.
    ///
    /// The bound of `expand` holds the largest hosts-format block list that `StevenBlack/hosts`
    /// publishes (5,030,945 bytes on 2026-12-16) and refuses a file of the bound plus one byte.
    #[test]
    fn a_file_over_the_bound_is_an_error_and_one_at_the_bound_is_read() -> Result<(), Box<dyn Error>>
    {
        assert_eq!(read_bounded(io::Cursor::new(b"abcd"), 4)?, b"abcd");
        assert_eq!(read_bounded(io::Cursor::new(b""), 0)?, b"");
        for (bytes, bound) in [
            (b"abcde".as_slice(), 4_u64),
            (b"a", 0),
            (&[0_u8; 4096], 4095),
        ] {
            let error = read_bounded(io::Cursor::new(bytes), bound)
                .err()
                .ok_or("a file over the bound was read")?;
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{bound}");
        }
        let largest = io::Read::take(io::repeat(b'#'), 5_030_945);
        assert_eq!(read_bounded(largest, MAX_HOSTS_BYTES)?.len(), 5_030_945);
        let over = io::Read::take(io::repeat(b'#'), MAX_HOSTS_BYTES.saturating_add(1));
        let error = read_bounded(over, MAX_HOSTS_BYTES)
            .err()
            .ok_or("a file over the bound of expand was read")?;
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let failed = read_bounded(Failing, 4)
            .err()
            .ok_or("a failed read gave bytes")?;
        assert_eq!(failed.kind(), io::ErrorKind::PermissionDenied);
        Ok(())
    }

    /// FU-TST-P62 and FU-TST-P73: the read of the system hosts file is bounded by 16 MiB, not by
    /// another number: a file of exactly 16,777,216 (`0x0100_0000`) bytes is read and one byte
    /// more is an empty table.
    ///
    /// The test above calls `read_bounded` with the constant itself, so it cannot see the bound
    /// that `from_path` hands it, and neither could this test if it sized its files by the
    /// constant: the size is the literal that the rustdoc, the CHANGELOG and the register name.
    /// Both files here go through the real read of the system file (the path injected on this
    /// thread), start with a line that lists `bigmarker` and are padded with a comment; a bound
    /// of half the size (8 MiB), of twice the size (32 MiB) or of `u64::MAX` fails one of the
    /// two.
    #[test]
    fn a_system_file_at_the_bound_is_read_and_one_byte_over_is_an_empty_table()
    -> Result<(), Box<dyn Error>> {
        let table_of = |bytes: &[u8]| -> io::Result<HostsTable> {
            let _file = SystemFile::with(bytes)?;
            Ok(system_table())
        };
        let mut bytes = b"10.9.8.7 bigmarker\n".to_vec();
        bytes.resize(0x0100_0000, b'#');
        assert_eq!(
            table_of(&bytes)?,
            HostsTable {
                lines: vec![line("10.9.8.7", &["bigmarker"])?]
            },
            "a file of the bound"
        );
        bytes.push(b'#');
        assert_eq!(
            table_of(&bytes)?,
            HostsTable::default(),
            "a file of the bound plus one byte"
        );
        Ok(())
    }

    /// The path that `Hosts::from_system` of `hickory-resolver` 0.26.3 reads (`hosts_path`).
    fn resolver_hosts_path() -> PathBuf {
        #[cfg(unix)]
        {
            PathBuf::from("/etc/hosts")
        }
        #[cfg(windows)]
        {
            PathBuf::from(env::var_os("SystemRoot").unwrap_or_default())
                .join(r"System32\drivers\etc\hosts")
        }
        #[cfg(not(any(unix, windows)))]
        {
            PathBuf::new()
        }
    }

    /// FU-DSC-P54: `expand` reads the table of the system hosts file, at the path that
    /// `Hosts::from_system` of `hickory-resolver` 0.26.3 reads (`hosts_path`).
    ///
    /// The oracle names that path itself, not the constant of the code: `/etc/hosts` on Unix and
    /// `%SystemRoot%\System32\drivers\etc\hosts` on Windows, where the code opens it through the
    /// object-manager link `\SystemRoot`. The two reads parse the same bytes, so the tables are
    /// equal on every machine (an empty one where the file cannot be read).
    #[test]
    fn the_system_table_is_the_table_of_the_system_file() {
        assert_eq!(
            system_table(),
            HostsTable::from_read(fs::read(resolver_hosts_path()))
        );
    }

    /// FU-TST-P60: the link that `SYSTEM_HOSTS` names opens on Windows and gives the bytes of the
    /// hosts file.
    ///
    /// Windows ships the file with comments only, so the table of the test above is empty whether
    /// or not the link opens. This test opens the link and compares the BYTES with a direct read
    /// of `%SystemRoot%\System32\drivers\etc\hosts` (the path that `hickory-resolver` reads, from
    /// the `SystemRoot` variable, which a test may read and the code may not). The file exists on
    /// every Windows install, so a failure to open is a defect.
    #[cfg(windows)]
    #[test]
    fn the_windows_system_hosts_file_opens_through_the_object_manager_link()
    -> Result<(), Box<dyn Error>> {
        let file = fs::File::open(SYSTEM_HOSTS)
            .map_err(|error| format!("open {SYSTEM_HOSTS}: {error}"))?;
        let through_the_link = read_bounded(file, MAX_HOSTS_BYTES)?;
        let oracle = resolver_hosts_path();
        let direct =
            fs::read(&oracle).map_err(|error| format!("read {}: {error}", oracle.display()))?;
        assert_eq!(through_the_link, direct);
        Ok(())
    }

    /// FU-TST-P60: the real `expand` reads the system hosts file and names a host that it lists.
    ///
    /// The file is one of the test's own, injected as the system file of this thread. No DNS
    /// question is sent for the listed host, with and without `rdns`, and a mutant that hands an
    /// empty table to `expand_with_hosts` (or reads another file) names `sysmarker` by the
    /// question that it asks instead.
    ///
    /// FU-TST-P82 (C30-U3-02): the entry point decides what a call makes, so it is pinned here, on
    /// the public `expand` (the laziness tests of `Sources` and `expand_with_hosts` take their own
    /// closures). Each call is awaited, so the read of the table runs where it runs in production
    /// (the blocking pool); the file counts its reads on any thread. The listed host reads the
    /// table once, the listed address reads it once with `rdns` and not at all without, and no
    /// call builds a resolver: a mutant that builds the resolver at the entry (and hands it over),
    /// or reads the table there, changes the recorder or the count.
    #[tokio::test]
    async fn expand_names_a_host_by_the_system_hosts_file() -> Result<(), Box<dyn Error>> {
        let file = SystemFile::with(b"# a comment\n10.9.8.7 sysmarker.example sysmarker\n")?;
        for rdns in ["false", "true"] {
            let dns = Refusing::start().await?;
            let transport = Tokio::new().with_dns_server(&dns.address.to_string())?;
            let policy = policy(&format!("rdns = {rdns}"))?;
            drop(built::take());
            let reads_before = file.opens();
            for host in ["sysmarker", "10.9.8.7"] {
                let expected = if host == "10.9.8.7" && rdns == "false" {
                    host
                } else {
                    "sysmarker.example"
                };
                assert_eq!(
                    policy.expand(&transport, host, true).await?,
                    expected,
                    "{host} rdns = {rdns}"
                );
            }
            assert_eq!(dns.questions(), 0, "rdns = {rdns}");
            assert!(
                built::take().is_empty(),
                "rdns = {rdns}: a resolver was built for calls that send no question"
            );
            assert_eq!(
                file.opens().saturating_sub(reads_before),
                if rdns == "false" { 1 } else { 2 },
                "rdns = {rdns}: the table is read once per call that consults it"
            );
        }
        Ok(())
    }

    /// FU-TST-P82 (C30-U3-02): a call that the table does not decide reads no table and builds no
    /// resolver.
    ///
    /// An IP literal that `rdns` does not look up, `::` (named by nothing) and two names that form
    /// no DNS name send no question and consult no table, so the real `expand` neither reads the
    /// system file nor builds a resolver for them: the call is answered whatever the machine's
    /// files say. A mutant that reads the table or builds the resolver at the entry point fails
    /// here with an explicit server that nothing listens to.
    #[tokio::test]
    async fn expand_reads_no_table_and_builds_no_resolver_for_a_call_that_needs_neither()
    -> Result<(), Box<dyn Error>> {
        let file = SystemFile::with(b"10.9.8.7 sysmarker.example sysmarker\n")?;
        let dns = Refusing::start().await?;
        let transport = Tokio::new().with_dns_server(&dns.address.to_string())?;
        drop(built::take());
        for (settings, host) in [
            ("rdns = false", "10.9.8.7"),
            ("rdns = true", "::"),
            ("rdns = true", "a..b"),
            ("rdns = true", "-lead.example"),
        ] {
            assert_eq!(
                policy(settings)?.expand(&transport, host, true).await?,
                host,
                "{host} {settings}"
            );
        }
        assert_eq!(file.opens(), 0, "the table was read");
        assert!(built::take().is_empty(), "a resolver was built");
        assert_eq!(dns.questions(), 0);
        Ok(())
    }

    /// FU-TST-P83 (C30-U4-03): `expand` builds the resolver that reads no hosts file, with the DNS
    /// server of its transport, once per call.
    ///
    /// The closure of `expand` that builds the resolver is a line of its own, and the tests that
    /// hand `expand_with_hosts` a builder of their own never reach it. `built` records `(explicit
    /// server, hosts file use)` of every resolver this thread asks for, as `resolver_choice.rs`
    /// does for the discovery and TXT sites. A system file with no entry sends the question, so
    /// the resolver is built: for a host (the forward lookup) and for an address (the reverse
    /// lookup). The server is a loopback socket that refuses every name, so the call is awaited to
    /// its end at once, on every OS, and no timer is waited for. A closure that builds a second
    /// resolver that reads the hosts file (`Auto`), or builds one without the transport's server,
    /// changes the record.
    ///
    /// FU-TST-P81 (C30-U3-01): the transport with no DNS server is the system arm: the machine's
    /// configuration is stood in by the same loopback server, so the arm is built the same way on
    /// every machine, the question reaches the server (which proves that the stand-in, not the
    /// machine's `/etc/resolv.conf`, made the resolver) and the record is `(false, Never)`.
    #[tokio::test]
    async fn expand_builds_the_resolver_that_reads_no_hosts_file() -> Result<(), Box<dyn Error>> {
        let _file = SystemFile::with(b"# no entry\n")?;
        let dns = Refusing::start().await?;
        let _system = StandIn::serving(dns.address);
        for (transport, explicit) in [
            (
                Tokio::new().with_dns_server(&dns.address.to_string())?,
                true,
            ),
            (Tokio::new(), false),
        ] {
            for (settings, host) in [("rdns = false", "unlisted"), ("rdns = true", "10.9.8.9")] {
                drop(built::take());
                let asked_before = dns.questions();
                assert_eq!(
                    policy(settings)?.expand(&transport, host, true).await?,
                    host,
                    "{host} {settings} explicit = {explicit}"
                );
                assert!(
                    dns.questions() > asked_before,
                    "{host} explicit = {explicit}: no question reached the server"
                );
                assert_eq!(
                    built::take(),
                    [(explicit, ResolveHosts::Never)],
                    "{host} {settings} explicit = {explicit}"
                );
            }
        }
        Ok(())
    }

    /// FU-TST-P60 and FU-TST-P61: a system hosts file that cannot be read is an empty table for
    /// the real `expand`, and the question IS asked.
    ///
    /// A path that does not exist, a directory (the read fails after the open on Unix), a file
    /// with a byte that is not UTF-8 and a file with a UTF-16 byte-order mark each leave the
    /// host `kdc` unlisted, so DNS is asked, finds nothing and `qualify_shortname` qualifies the
    /// host. A mutant that panics on the failed read, or returns its error, fails here.
    ///
    /// The stand-in of each case is made in its own iteration: a stand-in replaces the one before
    /// it on the thread, and the drop of any of them clears it, so four stand-ins made before the
    /// loop would leave the machine's file to the first three cases.
    #[tokio::test]
    async fn expand_over_an_unreadable_system_hosts_file_asks_dns() -> Result<(), Box<dyn Error>> {
        const LATIN1: &[u8] = b"127.0.0.1 localhost\n# caf\xe9\n10.0.0.30 kdc\n";
        const UTF16: &[u8] = b"\xff\xfe1\x000\x00.\x000\x00 \x00k\x00d\x00c\x00\n\x00";
        let missing = env::temp_dir().join(format!("rskrb5-hosts-missing-{}", process::id()));
        for index in 0_u8..4_u8 {
            let file = match index {
                0 => SystemFile::at(missing.clone()),
                1 => SystemFile::at(env::temp_dir()),
                2 => SystemFile::with(LATIN1)?,
                _ => SystemFile::with(UTF16)?,
            };
            let dns = Refusing::start().await?;
            let transport = Tokio::new().with_dns_server(&dns.address.to_string())?;
            let policy = policy("rdns = false\nqualify_shortname = corp.example")?;
            assert_eq!(
                policy.expand(&transport, "kdc", true).await?,
                "kdc.corp.example",
                "{:?}",
                file.path
            );
            assert!(
                dns.questions() > 0,
                "{:?}: no question was asked",
                file.path
            );
        }
        Ok(())
    }

    /// FU-DSC-P70 (C30-U4-02): the hosts table is read off the thread that polls the call.
    ///
    /// The read opens the file and parses up to 16 MiB: on the polling thread it stalls every other
    /// task of the worker (about 0.08 s for 5 MiB and 0.25 s for 16 MiB, the wall time of one call
    /// measured in a release build). The closure of the table records the thread that runs it; the
    /// test thread of a current-thread runtime polls the call, so a closure that ran inline would
    /// record the test thread.
    #[tokio::test]
    async fn the_hosts_table_is_read_off_the_thread_that_polls_the_call()
    -> Result<(), Box<dyn Error>> {
        let polling = thread::current().id();
        let ran_on = Arc::new(OnceLock::new());
        let recorder = Arc::clone(&ran_on);
        let name = policy("rdns = false")?
            .expand_with_hosts(
                "kdc",
                move || {
                    let _first = recorder.set(thread::current().id());
                    HostsTable::parse("10.0.0.5 kdc.example.com kdc\n")
                },
                || Err(ClientError::DnsResolverConfig("no resolver".to_owned())),
            )
            .await?;
        assert_eq!(name, "kdc.example.com");
        let reader = ran_on.get().ok_or("the table was not read")?;
        assert_ne!(*reader, polling, "the table was read on the polling thread");
        Ok(())
    }

    /// FU-TST-P92 (C30-U4-04): the polling thread stays free while the table is read.
    ///
    /// The test above pins THREAD IDENTITY, which a read on another thread that the polling thread
    /// waits for (a scoped thread that is joined) satisfies too, and that stalls the worker as the
    /// inline read does. This test pins the property: a task spawned on the SAME runtime runs while
    /// the read waits. The reader blocks for a message that only that task sends, for at most 5 s
    /// (reached only on failure), and an empty table is its answer when the message never comes.
    ///
    /// It is deterministic: the runtime of `#[tokio::test]` has one thread, which is the polling
    /// thread, so the task can run only there and only when the call yields, at the latest at its
    /// await of the read; nothing about scheduling decides it. A read that holds the polling thread
    /// (inline, or on a thread that the polling thread joins) never lets the task run. The call may
    /// wait for a permit of the process-wide bound, which the other tests of the binary hold while
    /// they read; the task has run by then, at the first yield of the call, and the channel keeps
    /// its message until the reader takes it, so that wait cannot change the outcome.
    #[tokio::test]
    async fn the_polling_thread_stays_free_while_the_table_is_read() -> Result<(), Box<dyn Error>> {
        let (sender, receiver) = mpsc::channel::<()>();
        let _task = tokio::spawn(async move {
            let _sent = sender.send(());
        });
        let result = policy("rdns = false")?
            .expand_with_hosts(
                "kdc",
                move || {
                    let sent = receiver.recv_timeout(Duration::from_secs(5)).is_ok();
                    HostsTable::parse(if sent {
                        "10.0.0.5 kdc.example.com kdc\n"
                    } else {
                        ""
                    })
                },
                || Err(ClientError::DnsResolverConfig("no resolver".to_owned())),
            )
            .await;
        assert_eq!(
            result.as_deref().ok(),
            Some("kdc.example.com"),
            "no task of the runtime ran while the table was read: {result:?}"
        );
        Ok(())
    }

    /// FU-DSC-P70 (C30-U4-02): a call that only the hosts table answers needs no Tokio runtime, as
    /// before the read moved to the blocking pool.
    ///
    /// `Tokio` does not require a runtime of the caller and a listed host, an IP literal that
    /// `rdns` does not look up and `::` need no DNS question, so such a call is polled to its end
    /// with a waker that wakes nothing, on a thread with no runtime. Outside a runtime there is no
    /// blocking pool to hand the read to: it is read on the polling thread, and the call is ready
    /// at its first poll.
    #[test]
    fn a_call_that_only_the_hosts_table_answers_needs_no_tokio_runtime()
    -> Result<(), Box<dyn Error>> {
        assert!(Handle::try_current().is_err(), "this thread has a runtime");
        let _file = SystemFile::with(b"10.9.8.7 sysmarker.example sysmarker\n")?;
        let transport = Tokio::new();
        for (settings, host, expected) in [
            ("rdns = false", "sysmarker", "sysmarker.example"),
            ("rdns = true", "sysmarker", "sysmarker.example"),
            ("rdns = true", "10.9.8.7", "sysmarker.example"),
            ("rdns = false", "10.9.8.7", "10.9.8.7"),
            ("rdns = true", "::", "::"),
        ] {
            let policy = policy(settings)?;
            let mut call = pin!(policy.expand(&transport, host, true));
            let Poll::Ready(result) = call.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            else {
                return Err(format!("{host} {settings}: pending with no runtime").into());
            };
            assert_eq!(result?, expected, "{host} {settings}");
        }
        Ok(())
    }

    /// FU-DSC-P70 (C30-U4-02): a read that the blocking pool does not complete is an empty table.
    ///
    /// The table is read by a task of the pool, which an unwind of the reader or a shutdown of the
    /// runtime ends without a result (a `JoinError`). The reader here unwinds with a payload
    /// (`resume_unwind` runs no panic hook). The call is then a call over an empty table, as one
    /// over a file that cannot be read: a host that the table would have listed is asked of DNS,
    /// and is qualified when nothing answers. A mutant that returns the error instead (or unwraps
    /// it) ends the call with the unwind.
    #[tokio::test]
    async fn a_read_the_blocking_pool_does_not_complete_is_an_empty_table()
    -> Result<(), Box<dyn Error>> {
        let dns = Refusing::start().await?;
        let transport = Tokio::new().with_dns_server(&dns.address.to_string())?;
        let name = timeout(
            Duration::from_secs(5),
            policy("rdns = false\nqualify_shortname = corp.example")?.expand_with_hosts(
                "kdc",
                || resume_unwind(Box::new("the reader ended without a table")),
                || expand_resolver(&transport),
            ),
        )
        .await??;
        assert_eq!(name, "kdc.corp.example");
        assert!(dns.questions() > 0, "the question was not asked");
        Ok(())
    }

    /// The state of a lock whose holder may have panicked: the tests that share state through one
    /// keep it consistent, so a poisoned lock is read as it is.
    fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// FU-DSC-P71 (C30-U3-01): a pool that cannot give the read a thread leaves the table read
    /// inline, as it was before the read moved to the pool, and no panic escapes.
    ///
    /// `spawn_blocking` of tokio 1.54.1 (`runtime/blocking/pool.rs`, `spawn_blocking`) panics `OS
    /// can't spawn worker thread` when the OS refuses a thread (a process at its `RLIMIT_NPROC`, a
    /// cgroup `pids.max`) and the pool has no thread at that moment (none started yet, or all ended
    /// after their keep-alive), or the refusal is not a temporary one, and the task is then still
    /// in the queue of the pool. The spawner of this test does the same: it keeps the work, as the
    /// queue does, and unwinds (`resume_unwind` runs no panic hook). The answer is the table of the
    /// file, read on the polling thread, and the work that a thread of the pool runs later finds
    /// the read taken and reads nothing.
    #[tokio::test]
    async fn a_refused_pool_thread_reads_the_table_inline() -> Result<(), Box<dyn Error>> {
        static LOCAL: Semaphore = Semaphore::const_new(1);
        let polling = thread::current().id();
        let reads = Arc::new(AtomicUsize::new(0));
        let ran_on = Arc::new(OnceLock::new());
        let free_while_reading = Arc::new(AtomicUsize::new(usize::MAX));
        let queue: Arc<Mutex<Vec<Work>>> = Arc::default();
        let (counted, recorder, observed, queued) = (
            Arc::clone(&reads),
            Arc::clone(&ran_on),
            Arc::clone(&free_while_reading),
            Arc::clone(&queue),
        );
        // The call runs as a task, so that a panic that escapes it is an error to assert on.
        let table = tokio::spawn(table_on_pool(
            &LOCAL,
            move || {
                let _before = counted.fetch_add(1, Ordering::SeqCst);
                let _first = recorder.set(thread::current().id());
                observed.store(LOCAL.available_permits(), Ordering::SeqCst);
                HostsTable::parse("10.0.0.5 kdc.example.com kdc\n")
            },
            move |work| {
                locked(&queued).push(work);
                resume_unwind(Box::new(
                    "OS can't spawn worker thread: Resource temporarily unavailable (os error 11)"
                        .to_owned(),
                ))
            },
        ))
        .await
        .map_err(|error| format!("the refusal of the pool escaped the call: {error}"))?;
        assert_eq!(
            table.hosts_address("kdc").map(|line| line.address),
            Some("10.0.0.5".parse()?),
            "the table was not read"
        );
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(ran_on.get(), Some(&polling), "the read did not run inline");
        assert_eq!(
            free_while_reading.load(Ordering::SeqCst),
            0,
            "the inline read held no permit"
        );
        assert_eq!(LOCAL.available_permits(), 1, "the permit was kept");
        let queued_work: Vec<Work> = locked(&queue).drain(..).collect();
        assert_eq!(queued_work.len(), 1, "the work was not queued");
        for work in queued_work {
            work();
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "the queued work read again"
        );
        assert_eq!(
            LOCAL.available_permits(),
            1,
            "the queued work changed the permits"
        );
        Ok(())
    }

    /// One poll of `call` with a waker that wakes nothing: the call advances as far as it can.
    fn poll_once<F>(call: Pin<&mut F>) -> Poll<F::Output>
    where
        F: Future,
    {
        call.poll(&mut Context::from_waker(Waker::noop()))
    }

    /// A reader that says it has started and then waits for the release that the test sends.
    ///
    /// The wait is bounded to 5 s and is reached only when the test fails.
    fn blocked_reader(
        started: oneshot::Sender<()>,
        release: mpsc::Receiver<()>,
    ) -> impl FnOnce() -> HostsTable + Send + 'static {
        move || {
            let _told = started.send(());
            let _released = release.recv_timeout(Duration::from_secs(5));
            HostsTable::parse("10.0.0.5 kdc.example.com kdc\n")
        }
    }

    /// FU-DSC-P72 (C30-U4-02): the permit of a read travels with the read, so a caller that is
    /// dropped while the read runs does not give the permit back early.
    ///
    /// The bound counts the reads that RUN, and the closure that the pool runs outlives a dropped
    /// call: a permit held by the future of the call would be released at its drop while the read
    /// still ran, and the bound would be false exactly under cancellation. The reader blocks until
    /// the test releases it, the call is dropped meanwhile, and the one permit must stay taken. It
    /// is given back when the read has ended, which acquiring it again can only show after the
    /// release: no polling and no sleep, and the waits (5 s) are reached only on failure.
    #[tokio::test]
    async fn a_call_dropped_mid_read_leaves_its_permit_with_the_read() -> Result<(), Box<dyn Error>>
    {
        static ONE: Semaphore = Semaphore::const_new(1);
        let (started, running) = oneshot::channel();
        let (release, blocked) = mpsc::channel();
        let pool = Handle::current();
        let mut call = Box::pin(table_on_pool(
            &ONE,
            blocked_reader(started, blocked),
            |work| pool.spawn_blocking(work),
        ));
        assert!(
            poll_once(call.as_mut()).is_pending(),
            "the call ended before the read"
        );
        timeout(Duration::from_secs(5), running).await??;
        assert_eq!(
            ONE.available_permits(),
            0,
            "the running read holds no permit"
        );
        drop(call);
        assert_eq!(
            ONE.available_permits(),
            0,
            "the permit went with the dropped call"
        );
        release.send(())?;
        drop(timeout(Duration::from_secs(5), ONE.acquire()).await??);
        Ok(())
    }

    /// FU-DSC-P72 (C30-U4-02): a call takes its permit before it asks the pool for a thread, so a
    /// burst waits on the semaphore and not on the threads of the pool.
    ///
    /// With the one permit taken by a read that blocks, a second call is polled once: it is pending
    /// and has not asked the pool (the spawner counts the calls). A call that asked first and
    /// waited for its permit in the closure of the pool would hold one of the pool's threads (512
    /// at most, shared with every other user of `spawn_blocking`) for the wait. When the first read
    /// ends, the second call goes on and reads.
    #[tokio::test]
    async fn a_call_takes_its_permit_before_it_asks_the_pool() -> Result<(), Box<dyn Error>> {
        static ONE: Semaphore = Semaphore::const_new(1);
        let asked = AtomicUsize::new(0);
        let (started, running) = oneshot::channel();
        let (release, blocked) = mpsc::channel();
        let pool = Handle::current();
        let mut first = Box::pin(table_on_pool(
            &ONE,
            blocked_reader(started, blocked),
            |work| {
                let _before = asked.fetch_add(1, Ordering::SeqCst);
                pool.spawn_blocking(work)
            },
        ));
        assert!(poll_once(first.as_mut()).is_pending());
        timeout(Duration::from_secs(5), running).await??;
        let mut second = Box::pin(table_on_pool(
            &ONE,
            || HostsTable::parse("10.0.0.6 other.example.com other\n"),
            |work| {
                let _before = asked.fetch_add(1, Ordering::SeqCst);
                pool.spawn_blocking(work)
            },
        ));
        assert!(
            poll_once(second.as_mut()).is_pending(),
            "the second call did not wait for a permit"
        );
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "the second call asked the pool before it had a permit"
        );
        release.send(())?;
        let other = timeout(Duration::from_secs(5), second).await?;
        assert_eq!(
            other.hosts_address("other").map(|line| line.address),
            Some("10.0.0.6".parse()?),
            "the second call did not read"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        let kdc = timeout(Duration::from_secs(5), first).await?;
        assert_eq!(
            kdc.hosts_address("kdc").map(|line| line.address),
            Some("10.0.0.5".parse()?),
            "the first call did not read"
        );
        Ok(())
    }

    /// FU-DSC-P72 (C30-U4-02): a read that unwinds on the pool gives its permit back.
    ///
    /// The permit lives in the frame of the pool's closure, so the unwind drops it; a permit that
    /// leaked would shrink the bound by one for every such read, until no call could read.
    #[tokio::test]
    async fn a_read_that_unwinds_gives_its_permit_back() -> Result<(), Box<dyn Error>> {
        static ONE: Semaphore = Semaphore::const_new(1);
        let pool = Handle::current();
        let table = timeout(
            Duration::from_secs(5),
            table_on_pool(
                &ONE,
                || resume_unwind(Box::new("the reader ended without a table")),
                |work| pool.spawn_blocking(work),
            ),
        )
        .await?;
        assert_eq!(table, HostsTable::default());
        assert_eq!(
            ONE.available_permits(),
            1,
            "the permit of a read that unwound was not given back"
        );
        Ok(())
    }

    /// A reader that counts its runs in `reads` and lists `kdc` at 10.0.0.5.
    fn counted_reader(reads: Arc<AtomicUsize>) -> impl FnOnce() -> HostsTable + Send + 'static {
        move || {
            let _before = reads.fetch_add(1, Ordering::SeqCst);
            HostsTable::parse("10.0.0.5 kdc.example.com kdc\n")
        }
    }

    /// FU-DSC-P73 (C30-U3-01): a call whose spawn panicked after a thread of the pool took the
    /// queued read answers the table of that read.
    ///
    /// `spawn_blocking` of tokio 1.54.1 puts the task in the queue of the pool before it panics on
    /// a refused thread, and a thread of the pool that is already running can take it before the
    /// call's arm for the refusal runs. The spawner of this test makes the pool always win: a
    /// thread runs the work, the spawner joins it and then unwinds (`resume_unwind` runs no panic
    /// hook). The call must answer the table that the work read, which it read once, and the permit
    /// must be back.
    #[tokio::test]
    async fn a_refused_pool_thread_that_loses_the_race_keeps_the_read() -> Result<(), Box<dyn Error>>
    {
        static LOCAL: Semaphore = Semaphore::const_new(1);
        let reads = Arc::new(AtomicUsize::new(0));
        let table = tokio::spawn(table_on_pool(
            &LOCAL,
            counted_reader(Arc::clone(&reads)),
            |work| {
                let _ran = thread::spawn(work).join();
                resume_unwind(Box::new(
                    "OS can't spawn worker thread: Out of memory (os error 12)".to_owned(),
                ))
            },
        ))
        .await
        .map_err(|error| format!("the refusal of the pool escaped the call: {error}"))?;
        assert_eq!(
            table.hosts_address("kdc").map(|line| line.address),
            Some("10.0.0.5".parse()?),
            "the table that the pool read was lost"
        );
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "the table was not read once"
        );
        assert_eq!(LOCAL.available_permits(), 1, "the permit was kept");
        Ok(())
    }

    /// FU-DSC-P73 (C30-U3-01): when the read that a thread of the pool took before the refused
    /// spawn unwinds, the call's wait for its table ends with an empty table.
    ///
    /// The call waits for the table of the work that took the read, and only that work holds the
    /// sender of the table, so the unwind of its reader drops the sender and ends the wait. A
    /// sender that anything else kept alive would make the call wait forever: the wait of 5 s is
    /// reached only then.
    #[tokio::test]
    async fn a_read_that_wins_the_race_and_unwinds_ends_the_wait_with_an_empty_table()
    -> Result<(), Box<dyn Error>> {
        static LOCAL: Semaphore = Semaphore::const_new(1);
        let table = timeout(
            Duration::from_secs(5),
            tokio::spawn(table_on_pool(
                &LOCAL,
                || resume_unwind(Box::new("the reader ended without a table")),
                |work| {
                    let _ran = thread::spawn(work).join();
                    resume_unwind(Box::new(
                        "OS can't spawn worker thread: Out of memory (os error 12)".to_owned(),
                    ))
                },
            )),
        )
        .await?
        .map_err(|error| format!("the refusal of the pool escaped the call: {error}"))?;
        assert_eq!(table, HostsTable::default());
        assert_eq!(LOCAL.available_permits(), 1, "the permit was kept");
        Ok(())
    }

    /// FU-DSC-P74 (C30-U4-01): a call dropped before its queued read has started gives its permit
    /// back, and the queued work then reads nothing.
    ///
    /// A pool whose threads are all busy keeps the work in its queue. The spawner of this test
    /// keeps it, as that queue does, and hands back a task that never ends. The call is polled
    /// once, so that it holds the permit and waits for the table, and is then dropped. A permit
    /// that stayed with the queued read would be held until a thread of that pool is free, by a
    /// read that no one waits for. Running the queued work afterwards, as a thread that becomes
    /// free would, must not read.
    #[tokio::test]
    async fn a_cancelled_call_whose_read_has_not_started_gives_its_permit_back()
    -> Result<(), Box<dyn Error>> {
        static ONE: Semaphore = Semaphore::const_new(1);
        let reads = Arc::new(AtomicUsize::new(0));
        let queue: Arc<Mutex<Vec<Work>>> = Arc::default();
        let queued = Arc::clone(&queue);
        let mut call = Box::pin(table_on_pool(
            &ONE,
            counted_reader(Arc::clone(&reads)),
            move |work| {
                locked(&queued).push(work);
                tokio::spawn(future::pending())
            },
        ));
        assert!(
            poll_once(call.as_mut()).is_pending(),
            "the call ended before the read"
        );
        assert_eq!(
            ONE.available_permits(),
            0,
            "the queued read holds no permit"
        );
        drop(call);
        assert_eq!(
            ONE.available_permits(),
            1,
            "the dropped call left its permit with a read that had not started"
        );
        let queued_work: Vec<Work> = locked(&queue).drain(..).collect();
        assert_eq!(queued_work.len(), 1, "the work was not queued");
        for work in queued_work {
            work();
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            0,
            "the queued work of the dropped call read"
        );
        assert_eq!(ONE.available_permits(), 1, "the queued work took a permit");
        Ok(())
    }

    /// FU-DSC-P74 (C30-U4-01): the same on a real pool of one thread that is busy.
    ///
    /// The runtime's blocking pool has one thread, held by a task that waits for the release of
    /// this test, so the read of the call waits in the queue of the pool. The call is polled once
    /// and dropped: the permit must be free while the pool is still busy. Then the busy task is
    /// released, and a task queued after the read is awaited: the pool's one thread takes its queue
    /// first in, first out, so the queued work of the dropped call has run by then, and it must
    /// not have read. The waits (5 s) are reached only on failure.
    #[test]
    fn a_cancelled_call_queued_behind_a_busy_pool_gives_its_permit_back()
    -> Result<(), Box<dyn Error>> {
        static ONE: Semaphore = Semaphore::const_new(1);
        let runtime = Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()?;
        let (release, held) = mpsc::channel::<()>();
        let busy =
            runtime.spawn_blocking(move || held.recv_timeout(Duration::from_secs(5)).is_ok());
        let reads = Arc::new(AtomicUsize::new(0));
        let mut call = Box::pin(table_on_pool(
            &ONE,
            counted_reader(Arc::clone(&reads)),
            |work| runtime.spawn_blocking(work),
        ));
        assert!(
            poll_once(call.as_mut()).is_pending(),
            "the call ended before the read"
        );
        assert_eq!(
            ONE.available_permits(),
            0,
            "the queued read holds no permit"
        );
        drop(call);
        assert_eq!(
            ONE.available_permits(),
            1,
            "the dropped call left its permit with the read queued in the busy pool"
        );
        release.send(())?;
        assert!(
            runtime.block_on(busy)?,
            "the busy task ended before its release"
        );
        runtime.block_on(runtime.spawn_blocking(|| ()))?;
        assert_eq!(
            reads.load(Ordering::SeqCst),
            0,
            "the queued work of the dropped call read"
        );
        assert_eq!(ONE.available_permits(), 1, "the queued work took a permit");
        Ok(())
    }

    /// What the readers of the bound test count.
    #[derive(Default)]
    struct Gate {
        /// The reads that have started.
        started: usize,
        /// The reads that run now.
        running: usize,
        /// The most reads that ran at once.
        peak: usize,
    }

    /// The counts and the signal that the readers of the bound test share.
    type Shared = Arc<(Mutex<Gate>, Condvar)>;

    /// A reader that counts itself, then waits until `calls` readers have started or every permit
    /// of the process is taken, and then leaves the count.
    ///
    /// The first is what a read with no bound reaches and the second what the bound reaches: no
    /// more can start. The wait of 1 s is reached only on a hang.
    fn gated_reader(shared: Shared, calls: usize) -> impl FnOnce() -> HostsTable + Send + 'static {
        move || {
            let (state, changed) = &*shared;
            {
                let mut counts = locked(state);
                counts.started = counts.started.saturating_add(1);
                counts.running = counts.running.saturating_add(1);
                counts.peak = counts.peak.max(counts.running);
            }
            changed.notify_all();
            let (mut finished, _expired) = changed
                .wait_timeout_while(locked(state), Duration::from_secs(1), |seen| {
                    seen.started < calls && HOSTS_READS.available_permits() > 0
                })
                .unwrap_or_else(PoisonError::into_inner);
            finished.running = finished.running.saturating_sub(1);
            drop(finished);
            HostsTable::parse("10.0.0.5 kdc.example.com kdc\n")
        }
    }

    /// FU-DSC-P72 (C30-U4-02): at most `MAX_HOSTS_READS` reads of the hosts file run at once in the
    /// process, however many calls there are.
    ///
    /// Eight calls of `expand_with_hosts` run on a multi-thread runtime, each over a reader that
    /// counts the reads running and waits for a message that the bound alone can send: until all
    /// eight have started (what a read with no bound reaches, 8 at once) or every permit of the
    /// process is taken (what the bound reaches: no more can start). The wait of 1 s is reached
    /// only on a hang. The maximum number running at once is then at most the bound. Other tests of
    /// the binary take permits too, which can only lower the maximum, and each of them releases its
    /// permit without waiting for this test: no test waits for a permit while it holds one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_reads_of_the_hosts_file_running_at_once_are_bounded() -> Result<(), Box<dyn Error>>
    {
        const CALLS: usize = 8;
        let gate = Arc::new((Mutex::new(Gate::default()), Condvar::new()));
        let mut calls = Vec::new();
        for _ in 0..CALLS {
            let policy = policy("rdns = false")?;
            let reader_gate = Arc::clone(&gate);
            calls.push(tokio::spawn(async move {
                policy
                    .expand_with_hosts("kdc", gated_reader(reader_gate, CALLS), || {
                        Err(ClientError::DnsResolverConfig("no resolver".to_owned()))
                    })
                    .await
            }));
        }
        for call in calls {
            assert_eq!(call.await??, "kdc.example.com");
        }
        let (state, _changed) = &*gate;
        let (started, peak) = {
            let counts = locked(state);
            (counts.started, counts.peak)
        };
        assert_eq!(started, CALLS, "a call did not read");
        assert!(
            peak <= MAX_HOSTS_READS,
            "{peak} reads of the hosts file ran at once, the bound is {MAX_HOSTS_READS}"
        );
        Ok(())
    }

    /// FU-DSC-P70 (C30-U4-02): the futures of `expand`, `candidates` and `acquire` still move to
    /// another worker thread.
    ///
    /// The read of the table is now awaited, so a value held across that await (the table, the
    /// reader, the runtime handle) is part of the future: a value that is not `Send` would stop
    /// every caller that spawns the call. The futures are made and dropped, not polled; the
    /// check is the compiler's. (They are not `Sync`, before and after: the resolver's lookup
    /// future is `dyn Future + Send`.)
    #[test]
    fn the_futures_of_expand_candidates_and_acquire_are_send() -> Result<(), Box<dyn Error>> {
        fn require_send<T>(value: T) -> T
        where
            T: Send,
        {
            value
        }
        let policy = policy("rdns = false")?;
        let transport = Tokio::new();
        let approves_all = |_requested: &str, _candidate: &str| true;
        drop(require_send(policy.expand(&transport, "host", true)));
        drop(require_send(policy.candidates(&transport, "host")));
        drop(require_send(policy.acquire(
            &transport,
            ("host", &approves_all),
            async |_name: &str| Ok::<(), ClientError>(()),
        )));
        Ok(())
    }

    /// What one `expand_with_hosts` made: how often it read the hosts table and how often it built
    /// the resolver.
    #[derive(Debug, Eq, PartialEq)]
    struct Made {
        /// The reads of the table.
        reads: usize,
        /// The builds of the resolver.
        builds: usize,
    }

    /// `expand_with_hosts` over the table of `lines` and a resolver builder that always fails, as
    /// the system resolver does where `/etc/resolv.conf` lists no nameserver, and what it made.
    async fn expand_without_resolver(
        lines: &str,
        settings: &str,
        host: &str,
    ) -> Result<(Result<String, ClientError>, Made), Box<dyn Error>> {
        let reads = Arc::new(AtomicUsize::new(0));
        let builds = AtomicUsize::new(0);
        let policy = policy(settings)?;
        let counted = Arc::clone(&reads);
        let text = lines.to_owned();
        let expanded = policy
            .expand_with_hosts(
                host,
                move || {
                    let _before = counted.fetch_add(1, Ordering::SeqCst);
                    HostsTable::parse(&text)
                },
                || {
                    let _before = builds.fetch_add(1, Ordering::SeqCst);
                    Err(ClientError::DnsResolverConfig(
                        "no nameservers found in config".to_owned(),
                    ))
                },
            )
            .await;
        Ok((
            expanded,
            Made {
                reads: reads.load(Ordering::SeqCst),
                builds: builds.load(Ordering::SeqCst),
            },
        ))
    }

    /// FU-DSC-P68 and FU-DSC-P69 (C30-U4-02, C30-U4-03): the resolver is built, and the hosts
    /// table is read, by the first lookup that needs it, at most once per call.
    ///
    /// The builder here fails (the system resolver of a host whose `/etc/resolv.conf` lists no
    /// nameserver does). A call that needs no resolver (neither a question nor a zone answer)
    /// succeeds with none and, where it consults no table either (an IP literal that is not looked
    /// up, a name that forms no DNS name), reads no table; a call that needs one fails with the
    /// documented error from the one build, whether the resolver would send a question or answer
    /// from its own special-use zones (FU-TST-P93). A host and its address that the table lists
    /// read it once for both.
    #[tokio::test]
    async fn the_resolver_and_the_table_are_made_by_the_first_lookup_that_needs_them()
    -> Result<(), Box<dyn Error>> {
        const LISTED: &str = "10.0.0.5 kdc.example.com kdc\n";
        let mut wrong = Vec::new();
        for (lines, rdns, host, expected, made) in [
            // No question and no table: an IP literal that rdns does not look up, `::` (named by
            // nothing), and names that form no DNS name.
            ("", "false", "10.0.0.5", Some("10.0.0.5"), (0, 0)),
            ("", "true", "::", Some("::"), (0, 0)),
            ("", "false", "a..b", Some("a..b"), (0, 0)),
            ("", "true", "-lead.example", Some("-lead.example"), (0, 0)),
            // The table answers: it is read once, for the host and for its address, and no
            // resolver is built.
            (LISTED, "false", "kdc", Some("kdc.example.com"), (1, 0)),
            (LISTED, "true", "kdc", Some("kdc.example.com"), (1, 0)),
            (LISTED, "true", "10.0.0.5", Some("kdc.example.com"), (1, 0)),
            (LISTED, "false", "10.0.0.5", Some("10.0.0.5"), (0, 0)),
            // A question is needed: the table has had its say, and the build fails once.
            (LISTED, "false", "other", None, (1, 1)),
            (LISTED, "true", "10.0.0.9", None, (1, 1)),
            ("", "false", "other", None, (1, 1)),
            // The resolver's own special-use zones (RFC 6761) answer with no packet, but the
            // resolver is built for them: where none can be built the call ends with the error,
            // after the table has had its say. A loopback address with no `rdns` is no question
            // at all, and a listed one is named by the table, so neither builds the resolver.
            ("", "true", "127.0.0.2", None, (1, 1)),
            ("", "true", "::1", None, (1, 1)),
            ("127.0.0.1 localhost\n", "true", "::1", None, (1, 1)),
            ("", "true", "::ffff:127.0.0.1", None, (1, 1)),
            ("", "true", "::127.0.0.1", None, (1, 1)),
            ("", "false", "localhost.", None, (1, 1)),
            ("", "true", "localhost.", None, (1, 1)),
            ("", "false", "foo.localhost", None, (1, 1)),
            ("", "true", "foo.localhost", None, (1, 1)),
            ("", "false", "127.0.0.2", Some("127.0.0.2"), (0, 0)),
            ("", "false", "::1", Some("::1"), (0, 0)),
            (
                "::1 ip6-localhost\n",
                "true",
                "::1",
                Some("ip6-localhost"),
                (1, 0),
            ),
        ] {
            let (result, used) =
                expand_without_resolver(lines, &format!("rdns = {rdns}"), host).await?;
            let answered = match (&result, expected) {
                (Ok(name), Some(wanted)) => name == wanted,
                (Err(ClientError::DnsResolverConfig(message)), None) => {
                    message == "no nameservers found in config"
                }
                _ => false,
            };
            let wanted = Made {
                reads: made.0,
                builds: made.1,
            };
            if !answered || used != wanted {
                wrong.push(format!(
                    "{lines:?} rdns = {rdns} {host}: answered as expected {answered}, \
                     made {used:?}, expected {wanted:?}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        Ok(())
    }

    /// FU-DSC-P68: a table and a resolver are made once however often they are used.
    ///
    /// A call that asks a forward and a reverse question uses the resolver twice; a call whose host
    /// and address the table lists uses the table twice. Each is made by its first use only.
    #[tokio::test]
    async fn the_sources_of_a_call_are_made_once() -> Result<(), Box<dyn Error>> {
        let reads = Arc::new(AtomicUsize::new(0));
        let builds = AtomicUsize::new(0);
        let transport = Tokio::new().with_dns_server("127.0.0.1:5300")?;
        let counted = Arc::clone(&reads);
        let mut sources = Sources::new(
            move || {
                let _before = counted.fetch_add(1, Ordering::SeqCst);
                HostsTable::parse("10.0.0.5 kdc\n")
            },
            || {
                let _before = builds.fetch_add(1, Ordering::SeqCst);
                expand_resolver(&transport)
            },
        );
        let made = || (reads.load(Ordering::SeqCst), builds.load(Ordering::SeqCst));
        assert_eq!(made(), (0, 0), "nothing made yet");
        for _ in 0_u8..3_u8 {
            assert_eq!(
                sources
                    .hosts()
                    .await
                    .hosts_address("kdc")
                    .map(|line| line.address),
                Some("10.0.0.5".parse()?)
            );
            let _resolver = sources.resolver()?;
        }
        assert_eq!(made(), (1, 1));
        Ok(())
    }

    /// FU-DSC-P57: the resolver of `expand` reads no hosts file.
    ///
    /// The resolver builder reads and parses the whole system hosts file, with no bound, unless
    /// its options say `Never`: `expand` reads the file itself, bounded, and no second read of
    /// it, whose table `expand` would drop, may happen. Both ways to build the resolver (the
    /// system's and one with an explicit server) are checked.
    #[test]
    fn the_resolver_of_expand_reads_no_hosts_file() -> Result<(), Box<dyn Error>> {
        let _system = StandIn::serving(SocketAddr::from((Ipv4Addr::LOCALHOST, 5300)));
        for transport in [
            Tokio::new(),
            Tokio::new().with_dns_server("127.0.0.1:5300")?,
        ] {
            assert_eq!(
                expand_resolver(&transport)?.options().use_hosts_file,
                ResolveHosts::Never,
                "{:?}",
                transport.dns_server()
            );
        }
        Ok(())
    }

    /// FU-DSC-P59: a mapped address and the address it maps are one address for `expand`, and `::`
    /// is named by nothing.
    ///
    /// `getnameinfo` of `glibc` reads `::ffff:10.0.0.1` as `10.0.0.1` (it names it by the file and
    /// asks `in-addr.arpa`), reads an IPv4-compatible address (`::10.0.0.4`) as an address of its
    /// own in the file, so that a line for it does not name `10.0.0.4` (the question for it is
    /// that of `10.0.0.4`: FU-DSC-P62), and refuses `::` without a hosts line and without a
    /// question, where `0.0.0.0` is an address like any other (measured on `glibc` 2.43 in a
    /// private namespace, 24 special addresses). The listed names are the answers of the table: no
    /// question is sent.
    #[tokio::test]
    async fn a_mapped_address_is_the_address_it_maps_and_the_unspecified_address_has_no_name()
    -> Result<(), Box<dyn Error>> {
        for (lines, host, rdns, expected, asks) in [
            // The address a host is given as, in the other family spelling.
            ("10.0.0.1 plain\n", "::ffff:10.0.0.1", true, "plain", false),
            (
                "10.0.0.1 plain\n",
                "::ffff:10.0.0.1",
                false,
                "::ffff:10.0.0.1",
                false,
            ),
            (
                "::ffff:10.0.0.2 mapped\n",
                "10.0.0.2",
                true,
                "mapped",
                false,
            ),
            (
                "::ffff:10.0.0.2 mapped\n",
                "::ffff:a00:2",
                true,
                "mapped",
                false,
            ),
            // A host listed under a mapped address, named by the first line of either spelling.
            ("::ffff:10.0.0.3 fwd\n", "fwd", true, "fwd", false),
            ("::ffff:10.0.0.3 fwd\n", "fwd", false, "fwd", false),
            (
                "10.0.0.5 first\n::ffff:10.0.0.5 second\n",
                "second",
                false,
                "second",
                false,
            ),
            (
                "10.0.0.5 first\n::ffff:10.0.0.5 second\n",
                "second",
                true,
                "first",
                false,
            ),
            (
                "::ffff:10.0.0.6 second\n10.0.0.6 first\n",
                "first",
                false,
                "first",
                false,
            ),
            (
                "::ffff:10.0.0.6 second\n10.0.0.6 first\n",
                "first",
                true,
                "second",
                false,
            ),
            // An IPv4-compatible address is not the IPv4 address: the question is asked.
            ("::10.0.0.4 compat\n", "10.0.0.4", true, "10.0.0.4", true),
            ("::10.0.0.4 compat\n", "::10.0.0.4", true, "compat", false),
            // `::` is named by nothing, `0.0.0.0` by the file or by DNS.
            (":: kdc\n", "::", true, "::", false),
            (":: kdc\n", "kdc", true, "kdc", false),
            ("::ffff:0.0.0.0 zero\n", "::", true, "::", false),
            ("0.0.0.0 kdc4\n", "0.0.0.0", true, "kdc4", false),
            ("::ffff:0.0.0.0 zero\n", "0.0.0.0", true, "zero", false),
            ("", "0.0.0.0", true, "0.0.0.0", true),
            ("", "::", true, "::", false),
        ] {
            let (name, questions) = expand_counting(
                move || HostsTable::parse(lines),
                &format!("rdns = {rdns}"),
                host,
            )
            .await?;
            assert_eq!(
                (name.as_str(), questions > 0),
                (expected, asks),
                "{lines:?} {host} rdns = {rdns}"
            );
        }
        Ok(())
    }

    /// FU-DSC-P61: for a query that is an IPv4 address `glibc` reads a `::1` line as `127.0.0.1`,
    /// in any spelling of `::1` and in file order, and for no other query.
    ///
    /// `parse_line` of `files-hosts.c` reads the IPv6 word of a line with `inet_pton(AF_INET6)`
    /// when the query is `AF_INET`: a mapped address gives the IPv4 address it maps, `::1` gives
    /// `htonl(INADDR_LOOPBACK)` and any other address no line. A mapped query and `::1` are IPv6
    /// queries, so the rule is one way: a `::1` line does not name `::ffff:127.0.0.1` (the
    /// resolver's own zone names it), and a `127.0.0.1` line does not name `::1`.
    #[tokio::test]
    async fn a_loopback_line_of_ipv6_names_127_0_0_1_for_an_ipv4_query_only()
    -> Result<(), Box<dyn Error>> {
        for (lines, host, expected) in [
            ("::1 only6\n", "127.0.0.1", "only6"),
            ("::1 first\n127.0.0.1 second\n", "127.0.0.1", "first"),
            ("::1 first\n127.0.0.1 second\n", "second", "first"),
            ("0::1 first\n127.0.0.1 second\n", "127.0.0.1", "first"),
            (
                "0000:0000:0000:0000:0000:0000:0000:0001 first\n127.0.0.1 second\n",
                "127.0.0.1",
                "first",
            ),
            ("::0.0.0.1 first\n127.0.0.1 second\n", "second", "first"),
            ("127.0.0.1 second\n::1 first\n", "127.0.0.1", "second"),
            ("::1 only6\n", "::ffff:127.0.0.1", "localhost"),
            ("127.0.0.1 only4\n", "::1", "localhost"),
            ("127.0.0.1 only4\n::1 only6\n", "::1", "only6"),
        ] {
            let (name, questions) =
                expand_counting(move || HostsTable::parse(lines), "rdns = true", host).await?;
            assert_eq!(
                (name.as_str(), questions),
                (expected, 0),
                "{lines:?} {host}"
            );
        }
        Ok(())
    }

    /// The address spellings of the grid: IPv4, IPv6, mapped, compatible, loopback and the
    /// unspecified address, each in the spellings `inet_pton` reads.
    const SPELLINGS: [&str; 30] = [
        "0.0.0.0",
        "127.0.0.1",
        "127.0.0.2",
        "10.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::2",
        "::ffff:10.0.0.1",
        "::ffff:a00:1",
        "::ffff:0.0.0.0",
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::ffff:127.0.0.2",
        "::10.0.0.1",
        "::a00:1",
        "::0.0.0.1",
        "::0.0.0.2",
        "::127.0.0.1",
        "::7f00:1",
        "64:ff9b::a00:1",
        "::ffff:0:10.0.0.1",
        "fe80::1",
        "FE80::1",
        "2001:db8::1",
        "::FFFF:10.0.0.1",
        "0:0:0:0:0:ffff:10.0.0.1",
        "0::1",
        "0000:0000:0000:0000:0000:0000:0000:0001",
        "1::",
    ];

    /// Whether `glibc` reads a hosts line that lists `file` as the address `query`.
    ///
    /// `parse_line` of `files-hosts.c` reads the address of a line for the family of the query
    /// (`hostbyaddr` compares the bytes): for an IPv4 query an IPv4 word is itself, an IPv6 word
    /// is the IPv4 address that it maps when it is mapped, `127.0.0.1` when it is `::1`, and
    /// no address otherwise; for an IPv6 query an IPv6 word is itself and an IPv4 word is the
    /// address that it maps (`AI_V4MAPPED`). Written over the bytes, not over the crate's rule.
    fn glibc_lists(file: IpAddr, query: IpAddr) -> bool {
        const MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        match (query, file) {
            (IpAddr::V4(wanted), IpAddr::V4(listed)) => wanted.octets() == listed.octets(),
            (IpAddr::V4(wanted), IpAddr::V6(listed)) => {
                let octets = listed.octets();
                let (prefix, word) = octets.split_at(12);
                if prefix == MAPPED {
                    word == wanted.octets()
                } else {
                    octets == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                        && wanted.octets() == [127, 0, 0, 1]
                }
            }
            (IpAddr::V6(wanted), IpAddr::V4(listed)) => {
                let octets = wanted.octets();
                let (prefix, word) = octets.split_at(12);
                prefix == MAPPED && word == listed.octets()
            }
            (IpAddr::V6(wanted), IpAddr::V6(listed)) => wanted.octets() == listed.octets(),
        }
    }

    /// The address that `glibc` asks the PTR question for when it is given `address`
    /// (`_nss_dns_gethostbyaddr2_r` of `dns-host.c`), over the bytes.
    ///
    /// An IPv6 address whose first twelve bytes are `0:0:0:0:0:ffff` (mapped) or all zero
    /// (compatible) is unmapped to the IPv4 address of its last four bytes, except `::0.0.0.1`
    /// (which is `::1`); `::` never reaches the question (`gethstbyad_r.c` refuses it first).
    fn glibc_asked(address: IpAddr) -> Result<IpAddr, Box<dyn Error>> {
        let IpAddr::V6(v6) = address else {
            return Ok(address);
        };
        let octets = v6.octets();
        let (prefix, word) = octets.split_at(12);
        let mapped = prefix == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        let compatible = prefix == [0_u8; 12] && word != [0, 0, 0, 1];
        Ok(if mapped || compatible {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(word)?))
        } else {
            address
        })
    }

    /// FU-DSC-P62: the PTR question is asked for the address that `glibc` asks it for, over every
    /// address of the grid.
    ///
    /// A mapped address and a compatible one (`::10.0.0.1`, `::a00:1`, `::0.0.0.2`) are asked as
    /// the IPv4 address they hold (`in-addr.arpa`); `::1`, in either spelling, and every other
    /// IPv6 address are asked as they are (`ip6.arpa`). `::` is left out: no question is asked for it.
    #[test]
    fn the_ptr_question_is_asked_for_the_address_that_glibc_asks_it_for()
    -> Result<(), Box<dyn Error>> {
        for spelling in SPELLINGS.into_iter().filter(|spelling| *spelling != "::") {
            let address: IpAddr = spelling.parse()?;
            assert_eq!(asked_address(address), glibc_asked(address)?, "{spelling}");
        }
        Ok(())
    }

    /// FU-DSC-P61: a hosts line names an address exactly when `glibc` reads the line as that
    /// address for the family of the query, over every pair of the grid.
    ///
    /// The query is an IPv4 address or an IPv6 address as the code received it: a mapped
    /// address is an IPv6 query, so a `::1` line does not name `::ffff:127.0.0.1`, and a
    /// `127.0.0.1` line does not name `::1`.
    #[test]
    fn a_hosts_line_names_an_address_as_glibc_reads_the_line_for_the_family_of_the_query()
    -> Result<(), Box<dyn Error>> {
        for file in SPELLINGS {
            let table = HostsTable::parse(&format!("{file} name\n"));
            for query in SPELLINGS {
                assert_eq!(
                    table.hosts_name(query.parse()?).is_some(),
                    glibc_lists(file.parse()?, query.parse()?),
                    "file {file} query {query}"
                );
            }
        }
        Ok(())
    }

    /// FU-DSC-P63: a first name that holds a backslash is no host name, at any position of the
    /// backslash, and the host is kept as it is.
    ///
    /// `glibc` gives the raw bytes of the name. The resolver's name parser reads `\c` as an escape
    /// and `\DDD` as a decimal byte, so `a\b` would become `ab`, `\a` would become `a` and
    /// `kdc\` would become `kdc`: a name that is not in the file would name the service. The
    /// crate's one rule for a name from text refuses every backslash ([`owner_name`]).
    #[tokio::test]
    async fn a_first_name_that_holds_a_backslash_is_no_host_name() -> Result<(), Box<dyn Error>> {
        let mut kept_wrongly = Vec::new();
        for (lines, host, rdns) in [
            ("10.0.0.5 a\\b other\n", "10.0.0.5", true),
            ("10.0.0.19 \\a other\n", "10.0.0.19", true),
            ("10.0.0.20 a\\ other\n", "10.0.0.20", true),
            ("10.0.0.21 kdc\\\n", "10.0.0.21", true),
            ("10.0.0.22 \\ other\n", "10.0.0.22", true),
            ("10.0.0.23 a\\\\b\n", "10.0.0.23", true),
            ("10.0.0.24 a\\.b\n", "10.0.0.24", true),
            ("10.0.0.25 a\\046b\n", "10.0.0.25", true),
            ("10.0.0.26 a\\098\n", "10.0.0.26", true),
            ("10.0.0.27 a\\1\n", "10.0.0.27", true),
            ("10.0.0.28 kdc\\ kdc\n", "kdc", false),
            ("10.0.0.29 kdc\\ kdc\n", "kdc", true),
        ] {
            let name = expand_over(lines, &format!("rdns = {rdns}"), host).await?;
            if name != host {
                kept_wrongly.push((lines, host, rdns, name));
            }
        }
        assert_eq!(kept_wrongly, Vec::new());
        // A later name that holds a backslash does not matter: the line is named by its first.
        assert_eq!(
            expand_over("10.0.0.30 ok a\\b\n", "rdns = true", "10.0.0.30").await?,
            "ok"
        );
        Ok(())
    }

    /// FU-DOC-P114 and FU-TST-P84: a hosts-table name with a label that starts with a hyphen, at ANY
    /// position, is no host name, where a DNS answer is refused for the first label only.
    ///
    /// The name of a line is read by the crate's one rule for a name from text ([`owner_name`]),
    /// which refuses the hyphen in every label, so the address of `ab.-cd.ef` or `a.b.-c` stays as
    /// it is and the alias `other` of the second line keeps its own text; a hyphen elsewhere in a
    /// label (`ab-.cd-.ef`) names the address. The same label in a CNAME target or a PTR name is a
    /// host name: `tests/discovery/hostnames.rs`
    /// (`a_hyphen_led_label_after_the_first_is_a_host_name_in_a_cname_or_ptr_answer`). This pins
    /// the rule: the code is right, so the test is red only under a mutation that reads a
    /// hosts-table name by the rule of a DNS answer.
    #[tokio::test]
    async fn a_hosts_table_name_with_a_hyphen_led_label_at_any_position_is_no_host_name()
    -> Result<(), Box<dyn Error>> {
        for (lines, host) in [
            ("10.0.0.40 ab.-cd.ef\n", "10.0.0.40"),
            ("10.0.0.41 a.b.-c other\n", "10.0.0.41"),
            ("10.0.0.41 a.b.-c other\n", "other"),
        ] {
            for rdns in ["false", "true"] {
                assert_eq!(
                    expand_over(lines, &format!("rdns = {rdns}"), host).await?,
                    host,
                    "{lines:?} {host} rdns = {rdns}"
                );
            }
        }
        assert_eq!(
            expand_over("10.0.0.42 ab-.cd-.ef\n", "rdns = true", "10.0.0.42").await?,
            "ab-.cd-.ef"
        );
        Ok(())
    }

    /// FU-DSC-P54: a host that forms no DNS name is never looked up, so the table is not consulted
    /// for it, and no question is sent.
    #[tokio::test]
    async fn a_host_that_forms_no_dns_name_is_not_looked_up_in_the_table()
    -> Result<(), Box<dyn Error>> {
        let table = || HostsTable::parse("10.0.0.3 a--b.example -lead.example\n");
        for rdns in ["false", "true"] {
            assert_eq!(
                expand_counting(table, &format!("rdns = {rdns}"), "-lead.example").await?,
                ("-lead.example".to_owned(), 0),
                "rdns = {rdns}"
            );
        }
        Ok(())
    }

    /// FU-DSC-P54: with an empty table the resolver's own `localhost` zone names a loopback
    /// address, on every call, and its own copy of the machine's hosts file is not consulted.
    ///
    /// The machine's file lists `::1` under several names on Debian, Ubuntu and WSL, and the
    /// resolver's table keeps them in a `HashMap` of random order: 32 calls with the real file
    /// behind the resolver would name `::1` by another name than `localhost` in all but 2^-31 of
    /// the runs there.
    #[tokio::test]
    async fn an_empty_table_names_loopback_by_the_resolvers_own_zone() -> Result<(), Box<dyn Error>>
    {
        for literal in ["127.0.0.1", "::1", "::0.0.0.1"] {
            for _ in 0_u8..32_u8 {
                assert_eq!(
                    expand_counting(HostsTable::default, "rdns = true", literal).await?,
                    ("localhost".to_owned(), 0),
                    "{literal}"
                );
            }
        }
        Ok(())
    }

    /// FU-DOC-P121 and FU-DOC-P123: the special-use zones answer `localhost` and a loopback address.
    ///
    /// The resolver's own zones answer a loopback address and a host that is `localhost` or below
    /// `.localhost`, and the table names the answer by the first name of its `::1` line.
    /// With `rdns` an unlisted loopback address (127/8, and the compatible form of one) is named
    /// `localhost`, and `localhost.` and `foo.localhost` are named by the file's name for `::1`, the
    /// first address of the zone's answer, so that name is `localhost` on the Debian file,
    /// `ip6-localhost` on the Ubuntu and WSL files and the host's own name on a cloud-init file that
    /// starts its `::1` line with it, where `glibc` gives `localhost` for the host and keeps
    /// `foo.localhost` and the address. No question is sent. The clause describes the zones of
    /// `hickory-resolver`, so this pin turns red when an update or the order of the sources changes
    /// them (it passes on the code that wrote the clause).
    #[tokio::test]
    async fn the_special_use_zones_name_localhost_by_the_file_for_ipv6()
    -> Result<(), Box<dyn Error>> {
        const DEBIAN: &str = "127.0.0.1\tlocalhost\n127.0.1.1\tdebhost\n\
                              ::1\tlocalhost ip6-localhost ip6-loopback\n";
        const UBUNTU: &str = "127.0.0.1 localhost\n127.0.1.1 myhost\n\
                              ::1     ip6-localhost ip6-loopback\n";
        const CLOUD_INIT: &str = "127.0.0.1 localhost\n::1 myhost.example.com myhost\n";
        const SIX: &str = "127.0.0.1 tux\n::1 six\n";
        // No `::1` line: the resolver's own zone names `::1`, not the machine's file.
        const NO_SIX: &str = "127.0.0.1 tux\n";
        for (file, rdns, host, expected) in [
            (NO_SIX, true, "localhost.", "localhost"),
            (NO_SIX, true, "foo.localhost", "localhost"),
            (SIX, true, "127.0.0.2", "localhost"),
            (SIX, true, "::127.0.0.2", "localhost"),
            (SIX, true, "localhost.", "six"),
            (SIX, true, "foo.localhost", "six"),
            (SIX, false, "foo.localhost", "foo.localhost"),
            (DEBIAN, true, "localhost.", "localhost"),
            (DEBIAN, true, "foo.localhost", "localhost"),
            (UBUNTU, true, "localhost.", "ip6-localhost"),
            (UBUNTU, true, "foo.localhost", "ip6-localhost"),
            (UBUNTU, true, "127.0.0.2", "localhost"),
            (CLOUD_INIT, true, "localhost.", "myhost.example.com"),
        ] {
            let settings = format!("rdns = {rdns}");
            assert_eq!(
                expand_counting(move || HostsTable::parse(file), &settings, host).await?,
                (expected.to_owned(), 0),
                "{file:?} {settings} {host}"
            );
        }
        Ok(())
    }
}
