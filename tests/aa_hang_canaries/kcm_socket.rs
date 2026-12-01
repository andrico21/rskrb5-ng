//! The KCM socket deadline: `Deadline::arm`, `Deadline::remaining` and the write.

use core::time::Duration;
use std::{
    env, fs,
    io::{self, Write as _},
    os::unix::{fs::MetadataExt as _, net::UnixListener},
    path::{Path, PathBuf},
    process,
    sync::mpsc,
    thread,
};

use rskrb5_ng::{
    ccache::{
        kcm::{Store, socket::Trust},
        stores::CredentialStore as _,
    },
    error::{Ccache as CcacheError, Kcm as Error, KcmStage},
};

use super::bounded::bounded;
use crate::context::TestError;

/// The name of the primary cache of the daemon at `path`, within `timeout`.
fn primary(path: &Path, timeout: Duration) -> io::Result<Result<String, CcacheError>> {
    let owner = fs::metadata(path)?.uid();
    let store = Store::new(path)
        .with_trust(Trust::new().with_uid(owner))
        .with_timeout(timeout);
    Ok(store
        .collection("")
        .and_then(|collection| collection.primary())
        .map(|cache| cache.name()))
}

/// A listener in a fresh private directory.
fn listen(label: &str) -> Result<(UnixListener, PathBuf), TestError> {
    let directory = env::temp_dir().join(format!("rskrb5-hang-kcm-{label}-{}", process::id()));
    fs::create_dir_all(&directory)?;
    let path = directory.join("kcm.sock");
    Ok((UnixListener::bind(&path)?, path))
}

/// Read one request frame: four length bytes, then that many.
fn skip_request(stream: &mut impl io::Read) -> io::Result<()> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let mut request =
        vec![0_u8; usize::try_from(u32::from_be_bytes(length)).map_err(io::Error::other)?];
    stream.read_exact(&mut request)
}

/// A peer that takes the request and never answers is cut off at the deadline.
///
/// Without an armed deadline, or with no time left reading as no limit, the
/// read waits for the peer for ever.
#[test]
fn a_silent_peer_is_cut_off_by_the_deadline() -> Result<(), TestError> {
    let (listener, path) = listen("silent")?;
    let (release, held) = mpsc::channel::<()>();
    let _daemon = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _peer) = listener.accept()?;
        skip_request(&mut stream)?;
        held.recv().map_err(io::Error::other)
    });
    let outcome = bounded("a request to a silent peer", move || {
        primary(&path, Duration::from_millis(100))
    })??;
    assert!(matches!(
        outcome,
        Err(CcacheError::Kcm(Error::Io { stage: KcmStage::Read, source })) if source.kind() == io::ErrorKind::TimedOut
    ));
    release.send(())?;
    Ok(())
}

/// The whole request reaches the daemon and its answer comes back.
///
/// A write that reported bytes it never sent would leave the daemon waiting for
/// the request.
#[test]
fn a_request_is_written_whole() -> Result<(), TestError> {
    let (listener, path) = listen("whole")?;
    let _daemon = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _peer) = listener.accept()?;
        skip_request(&mut stream)?;
        // The reply: body length, transport code 0, then status 0 and the name.
        let body = [&0_i32.to_be_bytes()[..], b"0:5\0"].concat();
        let mut frame = u32::try_from(body.len())
            .map_err(io::Error::other)?
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&0_i32.to_be_bytes());
        frame.extend_from_slice(&body);
        stream.write_all(&frame)
    });
    let name = bounded("a request to an answering peer", move || {
        primary(&path, Duration::from_secs(2))
    })???;
    assert_eq!(name, "KCM:0:5");
    Ok(())
}
