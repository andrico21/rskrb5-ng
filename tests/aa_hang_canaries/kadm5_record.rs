//! `record::write`: the first record of a kadm5 client reaches its server.

use core::time::Duration;
use std::time::SystemTime;

use rasn::der;
use rasn_kerberos::{EncryptedData, KerberosString, PrincipalName, Ticket};
use rskrb5_ng::{
    client::{TgsRepSession, principal::Principal},
    gss::Credential,
    kadm5::{Options, RemoteAdminClient},
    keytab::EncryptionKey,
    rpcsec_gss,
};
use tokio::{
    io::{AsyncReadExt as _, duplex},
    runtime::Builder,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::context::{Context as _, TestError};

/// The realm of the administrator and the server.
const REALM: &str = "EXAMPLE.COM";

/// A Kerberos string.
fn text(value: &str) -> Result<KerberosString, TestError> {
    KerberosString::from_bytes(value.as_bytes())
        .map_err(|cause| format!("Kerberos string: {cause:?}").into())
}

/// The administrator's credential for `kadmin/admin`: its ticket is well
/// formed, and no server opens it here.
fn credential() -> Result<Credential, TestError> {
    let ticket = Ticket {
        tkt_vno: 5_i32.into(),
        realm: text(REALM)?,
        sname: PrincipalName {
            r#type: 1,
            string: vec![text("kadmin")?, text("admin")?],
        },
        enc_part: EncryptedData {
            etype: 18,
            kvno: Some(1),
            cipher: vec![0xca; 48].into(),
        },
    };
    let now = SystemTime::now();
    let end = now
        .checked_add(Duration::from_hours(1))
        .context("an end time")?;
    Ok(Credential::from_service_ticket(&TgsRepSession::new(
        Principal::new(REALM, 1, ["admin", "admin"]),
        Principal::new(REALM, 1, ["kadmin", "admin"]),
        EncryptionKey::new(18, vec![0x2d; 32]),
        Zeroizing::new(der::encode(&ticket)?),
        [0; 4],
        now,
        end,
    )))
}

/// The client writes its opening `RPCSEC_GSS` call as one record.
///
/// A write that reported success and sent nothing would leave the server
/// waiting for a call, and the client for a reply, until its call timeout.
#[test]
fn the_opening_call_is_written_as_one_record() -> Result<(), TestError> {
    let credential = credential()?;
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            // Given a client that opens its context over one end of a pipe.
            let (client_end, mut server_end) = duplex(64 * 1024);
            let client = tokio::spawn(async move {
                RemoteAdminClient::over_stream(client_end, &credential, Options::new(REALM)).await
            });
            // When the other end reads, Then a whole last-fragment record arrives.
            let mut header = [0_u8; 4];
            let mut message = Vec::new();
            let read = timeout(Duration::from_secs(10), async {
                let _read: usize = server_end.read_exact(&mut header).await?;
                message.resize(
                    usize::try_from(u32::from_be_bytes(header) & 0x7fff_ffff)?,
                    0,
                );
                let _body: usize = server_end.read_exact(&mut message).await?;
                Ok::<_, TestError>(())
            })
            .await
            .context("a record within the bound")?;
            client.abort();
            read?;
            let record = [header.as_slice(), message.as_slice()].concat();
            let (decoded, consumed) =
                rpcsec_gss::decode_record(&record)?.context("a whole record")?;
            assert_eq!(consumed, record.len());
            assert!(!decoded.is_empty(), "an empty opening message");
            Ok(())
        })
}
