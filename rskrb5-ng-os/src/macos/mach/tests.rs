//! The Mach client against test services: its bounds, right accounting and
//! failure paths.
//!
//! The hooks at the top are the two things [`super`] asks of a test build: the
//! bound a test shortened for its own thread (a broken exchange then fails
//! after [`BOUND_MS`] instead of [`super::TIMEOUT_MS`]), and the count of the
//! messages the client destroyed. Every service here is checked in under a
//! name of its own and served by a thread of the test; no test touches the
//! system's services.

use core::{cell::Cell, error::Error as StdError, time::Duration};
use std::{process, sync::mpsc, thread};

use rskrb5_ng::{ccache::kcm::seam::KcmTransport as _, error::Kcm};

use super::{
    MachTransport, Port, RIGHT_RECEIVE, SHORTENED, Service, buffer_of, call, look_up,
    mach_port_get_refs, mach_task_self_, message, receive_right,
};
use crate::{Secret, error::Platform, mig};

std::thread_local! {
    /// How many received messages this thread destroyed.
    static DESTROYED: Cell<usize> = const { Cell::new(0) };
}

/// The bound of the calls of the tests that exchange messages, in milliseconds.
///
/// A local exchange takes a few, so this leaves a wide margin, and a broken
/// one still ends before the mutation harness gives up on a test run.
pub(crate) const BOUND_MS: u32 = 1_500;

/// Note that this thread destroyed a received message.
pub(super) fn count_destroyed() {
    DESTROYED.with(|count| count.set(count.get().saturating_add(1)));
}

/// How many received messages this thread has destroyed.
fn destroyed() -> usize {
    DESTROYED.with(Cell::get)
}

/// Gives the bound of this thread's calls back when dropped.
#[derive(Debug)]
pub(crate) struct Shortened(Option<u32>);

// Drop audit: restores one thread-local cell; it cannot block.
impl Drop for Shortened {
    fn drop(&mut self) {
        SHORTENED.with(|bound| bound.set(self.0));
    }
}

/// Shorten the bound of this thread's calls to `milliseconds` until the
/// guard is dropped.
pub(crate) fn shorten(milliseconds: u32) -> Shortened {
    Shortened(SHORTENED.with(|bound| bound.replace(Some(milliseconds))))
}

/// A KCM request of opcode `0x1234`.
const REQUEST: [u8; 4] = [2, 0, 0x12, 0x34];
/// `MACH_PORT_RIGHT_SEND`.
const RIGHT_SEND: u32 = 0;
/// `MACH_RCV_TIMED_OUT`.
const RCV_TIMED_OUT: i32 = 0x1000_4003;
/// `KERN_INVALID_NAME`.
const INVALID_NAME: i32 = 15;
/// How long a test waits for a call that must return: a call that blocks for
/// ever makes the test fail after this, instead of hanging it.
const WATCHDOG: Duration = Duration::from_secs(5);

/// A service name unique to this process and `label`.
fn unique(label: &str) -> String {
    format!("org.rskrb5-ng.test.mach.{}.{label}", process::id())
}

/// Run `work` on a thread of its own and wait for its result for at most
/// [`WATCHDOG`].
fn bounded<T, F>(work: F) -> Result<T, Box<dyn StdError>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (sender, receiver) = mpsc::channel();
    let _detached: thread::JoinHandle<()> = thread::spawn(move || {
        drop(sender.send(work()));
    });
    receiver
        .recv_timeout(WATCHDOG)
        .map_err(|_timeout| "the call did not return within the watchdog bound".into())
}

/// The user references the task holds of `right` under the name `name`.
fn refs(name: Port, right: u32) -> Result<u32, Platform> {
    let mut count = 0_u32;
    // SAFETY: `count` is a valid, writable `mach_port_urefs_t`.
    #[expect(unsafe_code, reason = "FFI call")]
    let code = unsafe { mach_port_get_refs(mach_task_self_, name, right, &raw mut count) };
    if code == 0 {
        Ok(count)
    } else {
        Err(Platform::MachRpc { code })
    }
}

/// Receive one request and answer it with a message that is not a reply.
fn serve_garbage(service: &Service) -> Result<(), Platform> {
    let mut buffer = buffer_of(&[])?;
    message(&mut buffer, None, Some(&service.0))?;
    let (reply_port, _body) = mig::decode_request(buffer.as_slice())?;
    let mut encoded = mig::reply(reply_port, 0, &[], 0)?.to_vec();
    let id = encoded
        .get_mut(20..24)
        .ok_or(Platform::MachRpc { code: INVALID_NAME })?;
    id.copy_from_slice(&0x2a_u32.to_le_bytes());
    let mut out = buffer_of(&encoded)?;
    message(&mut out, Some(encoded.len()), None)
}

/// A service that never answers is given up on at the call's bound, with
/// the kernel's timeout: a call without the timeout options waits for ever.
#[test]
fn a_silent_service_ends_the_call_at_its_bound() -> Result<(), Box<dyn StdError>> {
    // Given a registered service that never serves.
    let name = unique("silent");
    let _silent = Service::check_in(&name)?;
    // When a call is made with a short bound.
    let outcome = bounded(move || {
        let _short = shorten(100);
        call(&name, &REQUEST).err()
    })?;
    // Then it fails with the kernel's timeout.
    assert_eq!(
        outcome,
        Some(Platform::MachRpc {
            code: RCV_TIMED_OUT
        })
    );
    Ok(())
}

/// The client sends a body and takes the answer, in band and out of line,
/// through the transport of the KCM store.
#[test]
fn a_service_receives_and_answers_in_band_and_out_of_line_bodies() -> Result<(), Box<dyn StdError>>
{
    // Given a service that answers every request with its body.
    let name = unique("echo");
    let service = Service::check_in(&name)?;
    let _server: thread::JoinHandle<Result<(), Platform>> = thread::spawn(move || {
        for _ in 0..2_u8 {
            service.serve_one(|request| Secret::from(request.to_vec()))?;
        }
        Ok(())
    });
    let _bound = shorten(BOUND_MS);
    let transport = MachTransport::new(name);
    // When a short and a long body are sent.
    for length in [16_usize, 3000] {
        let payload = vec![0x5a; length];
        let reply = transport.call(&payload)?;
        // Then each comes back whole.
        assert_eq!(reply, payload, "a body of {length} bytes");
    }
    Ok(())
}

/// A server that refuses a request is reported with the opcode of that
/// request and the server's status.
#[test]
fn a_refusal_names_the_opcode_of_its_request() -> Result<(), Box<dyn StdError>> {
    // Given a service that answers with a nonzero status.
    let name = unique("refuse");
    let service = Service::check_in(&name)?;
    let _server: thread::JoinHandle<Result<(), Platform>> = thread::spawn(move || {
        service.serve_with_status(5_i32, |_request| Secret::from(Vec::new()))
    });
    let _bound = shorten(BOUND_MS);
    // When a request of opcode 0x1234 is sent.
    let refused = MachTransport::new(name).call(&REQUEST);
    // Then the error carries that opcode and the status.
    assert!(
        matches!(
            refused,
            Err(Kcm::Daemon {
                opcode: 0x1234,
                code: 5_i32
            })
        ),
        "{refused:?}"
    );
    Ok(())
}

/// A received message that is not a reply is destroyed, so that the rights
/// and memory it carries are released.
#[test]
fn a_reply_that_fails_the_checks_is_destroyed() -> Result<(), Box<dyn StdError>> {
    // Given a service that answers with a message of another id.
    let name = unique("garbage");
    let service = Service::check_in(&name)?;
    let _server: thread::JoinHandle<Result<(), Platform>> =
        thread::spawn(move || serve_garbage(&service));
    let _bound = shorten(BOUND_MS);
    let before = destroyed();
    // When a call is made.
    let failed = call(&name, &REQUEST).err();
    // Then the reply is refused and its message destroyed once.
    assert_eq!(
        failed,
        Some(Platform::MalformedReply {
            cache_type: "KCM",
            reason: "reply id or ports"
        })
    );
    assert_eq!(destroyed().saturating_sub(before), 1, "destroyed messages");
    Ok(())
}

/// A looked-up service port is released when its right is dropped.
#[test]
fn a_dropped_send_right_is_given_back() -> Result<(), Box<dyn StdError>> {
    // Given one lookup of a registered service.
    let name = unique("send");
    let _service = Service::check_in(&name)?;
    let first = look_up(&name)?;
    let held = refs(first.0, RIGHT_SEND)?;
    // When a second lookup of the same port is made, and dropped.
    let second = look_up(&name)?;
    let (second_name, doubled) = (second.0, refs(second.0, RIGHT_SEND)?);
    drop(second);
    // Then the second lookup added a send reference and gave it back.
    assert_eq!(second_name, first.0, "both lookups name the port alike");
    assert_eq!(doubled, held.saturating_add(1), "the second lookup's right");
    assert_eq!(
        refs(first.0, RIGHT_SEND)?,
        held,
        "the dropped lookup kept its send reference"
    );
    Ok(())
}

/// A receive right is destroyed when it is dropped: its name is gone.
#[test]
fn a_dropped_receive_right_is_destroyed() -> Result<(), Box<dyn StdError>> {
    // Given a new port.
    let right = receive_right()?;
    let port = right.0;
    assert_eq!(refs(port, RIGHT_RECEIVE)?, 1, "a new port's receive right");
    // When its right is dropped.
    drop(right);
    // Then the name no longer denotes a right.
    assert_eq!(
        refs(port, RIGHT_RECEIVE),
        Err(Platform::MachRpc { code: INVALID_NAME })
    );
    Ok(())
}
