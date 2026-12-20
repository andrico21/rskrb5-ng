//! The discovery with an explicit DNS server in a process whose environment has no `SystemRoot`.
//!
//! `hickory-resolver` 0.26.3 builds a resolver whose `use_hosts_file` is `Auto` or `Always` by
//! reading the machine's hosts file, and on Windows the path of that file comes from the
//! `SystemRoot` variable through an `expect` (`hosts.rs:229-235`), which panics where the
//! variable is unset (`resolver.rs:565-567` calls it before `unwrap_or_default` could turn an
//! error into an empty table). A service host that clears its environment is such a process, so
//! the resolver of an explicit DNS server must not be built with the machine's hosts file.
//!
//! The child is this test binary run again, so the file reads the environment and the path of the
//! running binary: it is a test-only file for the ambient-read guard. The child runs in a
//! directory of its own and writes a marker after the resolver build and another after the
//! discovery; the parent asserts on the markers (the property: both calls returned), never on
//! the exit code alone. Windows is the only target where the variable decides the path, so no
//! other target compiles the file.

#![cfg(windows)]

use core::{
    error::Error,
    net::{IpAddr, Ipv4Addr},
};
use std::{
    env, fs,
    path::PathBuf,
    process::{self, Command},
};

use tokio::runtime::Builder;

use super::{KdcProtocol, Tokio, closed_port_tests::reserve_closed_tcp_port};
use crate::{config::Config, discovery::records::locate_resolver};

/// Marks the child process.
const CHILD: &str = "RSKRB5_NO_SYSTEM_ROOT_CHILD";

/// The libtest name of the test that runs the child.
const TEST: &str = "client::transport::no_system_root_tests::an_explicit_server_resolver_is_built_without_a_system_root";

/// The marker the child writes when the resolver build has returned.
const BUILT: &str = "built";

/// The marker the child writes when the discovery has returned.
const DISCOVERED: &str = "discovered";

/// A fresh, empty directory, removed with whatever the child left in it when it is dropped, so
/// also when an assertion fails.
struct ChildDirectory(PathBuf);

impl ChildDirectory {
    /// Create the directory under the temporary directory, named by the process id.
    fn new() -> Result<Self, Box<dyn Error>> {
        let path = env::temp_dir().join(format!("rskrb5-no-system-root-{}", process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

// Drop audit: removes the directory of this test, with what the child left in it, by the
// synchronous `remove_dir_all` on the test's own thread; an error is ignored because nothing can
// act on it while an assertion failure unwinds.
impl Drop for ChildDirectory {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

/// The resolver of the discovery of servers is built, and the discovery returns, in a process
/// without `SystemRoot`: no panic in the build of a resolver with an explicit DNS server.
///
/// The child builds the resolver by itself first (no runtime and no socket, so nothing but the
/// build can fail it), then runs `discover_kdcs` through `Tokio::with_dns_server` on a closed
/// loopback port to completion (a budget of two seconds ends a lookup that waits): the answer is
/// an error or a list, and either is a return. A
/// build that reads the machine's hosts file panics inside the resolver builder, the child exits
/// with code 101 and the first marker is missing.
#[test]
fn an_explicit_server_resolver_is_built_without_a_system_root() -> Result<(), Box<dyn Error>> {
    if env::var_os(CHILD).is_some() {
        let _built = locate_resolver(Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 5300)));
        fs::write(BUILT, b"")?;
        let port = reserve_closed_tcp_port()?;
        let transport = Tokio::new().with_dns_server(&format!("127.0.0.1:{port}"))?;
        let config = Config::parse("[libdefaults]\ndns_lookup_kdc = true\nrequest_timeout = 2s\n")?;
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let _found =
            runtime.block_on(transport.discover_kdcs(&config, "EXAMPLE.COM", KdcProtocol::Udp));
        fs::write(DISCOVERED, b"")?;
        return Ok(());
    }
    let directory = ChildDirectory::new()?;
    let output = Command::new(env::current_exe()?)
        .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env_remove("SystemRoot")
        .current_dir(&directory.0)
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        directory.0.join(BUILT).exists(),
        "the build of the resolver did not return ({}):\n{stderr}",
        output.status
    );
    assert!(
        output.status.success() && directory.0.join(DISCOVERED).exists(),
        "the discovery did not return ({}):\n{stderr}",
        output.status
    );
    Ok(())
}
