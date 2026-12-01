//! The sans-io `RpcClient` against the loopback server.
//!
//! Call numbering, the context handle, replies to calls that are not
//! outstanding, and the GSS major status of the context-creation reply (RFC 2203
//! sections 5.2.2 and 5.3.3; todo 29 mutation triage, lane B).

use core::time::Duration;

use rskrb5_ng::{
    error::{Kadm5, Rpc},
    gss::{InitiatorOptions, Name},
    kadm5::RemoteAdminClient,
    rpcsec_gss::{self, InitStep, Program, Protection, RpcClient},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream},
    time,
};

use super::{
    context::{Context as _, TestError},
    operations::canned,
    server::{self, Init, Script},
    support,
    wire::{Reader, Writer},
};

/// The kadm5 v4 API version on the wire (`admin.h:185-188`).
const V4: u32 = 0x1234_5704;

/// `INIT` (MIT `kadm_rpc.h`).
const INIT: u32 = 13;

/// Send `message` as one record and read the record that answers it.
async fn exchange(stream: &mut DuplexStream, message: &[u8]) -> Result<Vec<u8>, TestError> {
    stream
        .write_all(&rpcsec_gss::encode_record(message))
        .await?;
    let mut buffer = Vec::new();
    loop {
        if let Some((record, _)) = rpcsec_gss::decode_record(&buffer)? {
            return Ok(record.to_vec());
        }
        let mut chunk = [0_u8; 4096];
        let read = time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await??;
        if read == 0 {
            return Err("the server closed the stream".into());
        }
        buffer.extend_from_slice(chunk.get(..read).context("the bytes read")?);
    }
}

/// The handle in the `RPCSEC_GSS` credential of a call message.
fn handle(message: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut call = Reader::new(message);
    for _ in 0_u8..6 {
        let _: u32 = call.u32()?;
    }
    assert_eq!(call.u32()?, server::RPCSEC_GSS);
    let mut credential = Reader::new(call.opaque()?);
    for _ in 0_u8..4 {
        let _: u32 = credential.u32()?;
    }
    Ok(credential.opaque()?.to_vec())
}

/// The XID a call message carries.
fn xid(message: &[u8]) -> Result<u32, TestError> {
    Reader::new(message).u32()
}

/// Calls are numbered one XID and one sequence number apart, carry the
/// server's handle, and a reply is accepted only once.
#[tokio::test]
async fn calls_are_numbered_and_answered_once() -> Result<(), TestError> {
    // Given a client of the loopback server's program.
    let (mut stream, server) = server::spawn(canned(), Script::plain());
    let credential = support::credential()?;
    let target = Name::from_principal(&support::service());
    let initiator = RpcClient::initiator(target, InitiatorOptions::new());
    let mut client = RpcClient::new(Program::new(2112, 2), Protection::Privacy, initiator)?;
    assert!(!client.is_established());
    // When the context is created.
    let start = client.start(&credential)?;
    let reply = exchange(&mut stream, start.message()).await?;
    let step = client.continue_init(&credential, &reply)?;
    // Then it is established with the server's window.
    assert!(matches!(step, InitStep::Established), "{step:?}");
    assert!(client.is_established());
    assert_eq!(client.window(), 32);
    // When two data calls are made.
    let arguments = Writer::new().u32(V4).finish();
    let first = client.call(INIT, &arguments)?;
    let first_reply = exchange(&mut stream, first.message()).await?;
    drop(client.reply(&first, &first_reply)?);
    let second = client.call(INIT, &arguments)?;
    let second_reply = exchange(&mut stream, second.message()).await?;
    drop(client.reply(&second, &second_reply)?);
    // Then the second one's reply is not accepted again.
    let again = client.reply(&second, &second_reply);
    assert!(
        matches!(again, Err(Rpc::UnexpectedStep(_))),
        "{:?}",
        again.err()
    );
    // And each call names its procedure, its sequence number and the XID
    // after the previous one, and carries the server's handle.
    assert_eq!(
        (first.procedure(), first.sequence(), second.sequence()),
        (INIT, 1, 2)
    );
    assert_eq!(first.xid(), xid(first.message())?);
    assert_eq!(first.xid(), start.xid().wrapping_add(1));
    assert_eq!(second.xid(), first.xid().wrapping_add(1));
    assert_eq!(handle(first.message())?, b"hndl");
    drop(stream);
    drop(server.await?);
    Ok(())
}

/// A context-creation reply with a GSS failure status ends the creation
/// with that status; one that asks to continue after the last token is
/// refused (MIT `auth_gss.c` `authgss_refresh`).
#[tokio::test]
async fn context_creation_follows_the_major_status() -> Result<(), TestError> {
    // GSS_S_FAILURE.
    let failure = 0x000d_0000;
    for major in [failure, 1] {
        // Given a server that answers the creation with `major` and its last token.
        let (stream, server) = server::spawn(
            canned(),
            Script {
                init: Init::Major(major),
                ..Script::plain()
            },
        );
        let credential = support::credential()?;
        // When the client connects.
        let result = RemoteAdminClient::over_stream(stream, &credential, support::options()).await;
        // Then the failure names its status and the continuation is refused.
        let refused = match &result {
            Err(Kadm5::Rpc(Rpc::ContextCreation {
                major: got,
                minor: 0,
            })) => *got,
            Err(Kadm5::Rpc(Rpc::UnexpectedStep(_))) => 1,
            _ => 0,
        };
        assert_eq!(refused, major, "{:?}", result.err());
        drop(server.await?);
    }
    Ok(())
}
