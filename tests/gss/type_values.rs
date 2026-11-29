//! The values of the mechanism's plain types.
//!
//! Context flag sets, IOV buffer type numbers (`GSS_IOV_BUFFER_TYPE_*`, the
//! flag bits masked off), IOV buffer values and the redacted `Debug` form of
//! channel bindings and transfer blobs.

use rskrb5_ng::{
    error::Gss,
    gss::{
        AcceptorOptions, ChannelBindings, ContextFlags, Credential, InitiatorOptions, IovBuffer,
        IovKind, TransferBlob,
    },
    spnego::oid::ObjectIdentifier,
};

use super::{
    context::{Context as _, TestError},
    support::{HOST, keytab},
};

/// Every IOV kind with its `GSS_IOV_BUFFER_TYPE_*` number.
const KINDS: [(IovKind, u32); 9] = [
    (IovKind::Empty, 0),
    (IovKind::Data, 1),
    (IovKind::Header, 2),
    (IovKind::MechParams, 3),
    (IovKind::Trailer, 7),
    (IovKind::Padding, 9),
    (IovKind::Stream, 10),
    (IovKind::SignOnly, 11),
    (IovKind::MicToken, 12),
];

/// A union holds the flags of either set, each once.
#[test]
fn flag_unions_hold_both_sets() {
    assert_eq!(
        ContextFlags::MUTUAL
            .union(ContextFlags::MUTUAL | ContextFlags::REPLAY)
            .bits(),
        6
    );
    assert_eq!(ContextFlags::DELEG.union(ContextFlags::CONF).bits(), 0x11);
}

/// Each kind has its number, each number (with flag bits above the low 16
/// bits) its kind, and the unassigned numbers none.
#[test]
fn iov_kinds_map_to_their_numbers() {
    for &(kind, code) in &KINDS {
        assert_eq!(kind.code(), code, "{kind:?}");
        assert_eq!(IovKind::from_code(code), Some(kind), "{code}");
        assert_eq!(
            IovKind::from_code(code | 0x1_0000),
            Some(kind),
            "{code} with a flag"
        );
    }
    for unassigned in [4, 5, 6, 8, 13, 0xffff] {
        assert_eq!(IovKind::from_code(unassigned), None, "{unassigned}");
    }
}

/// A buffer gives up exactly its bytes.
#[test]
fn iov_buffers_give_up_their_bytes() {
    assert_eq!(
        IovBuffer::new(IovKind::Data, vec![5, 6, 7])
            .into_value()
            .as_slice(),
        [5, 6, 7]
    );
    assert!(
        IovBuffer::empty(IovKind::Header).into_value().is_empty(),
        "an empty buffer gives up no bytes"
    );
}

/// Channel bindings show their address types and the length of their
/// application data, never the data.
#[test]
fn channel_binding_debug_hides_the_data() -> Result<(), TestError> {
    let bindings = ChannelBindings::new(b"tls-exporter secret".to_vec())?;
    let shown = format!("{bindings:?}");
    assert!(shown.starts_with("ChannelBindings"), "{shown}");
    assert!(shown.contains("application_data_len: 19"), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
    Ok(())
}

/// A blob shows its length only and gives up exactly its bytes.
#[test]
fn transfer_blobs_show_their_length_and_give_up_their_bytes() {
    assert!(
        format!("{:?}", TransferBlob::from_bytes(vec![9, 8, 7, 6])).starts_with("TransferBlob")
    );
    assert!(format!("{:?}", TransferBlob::from_bytes(vec![9, 8, 7, 6])).contains("len: 4"));
    assert_eq!(
        TransferBlob::from_bytes(vec![9, 8, 7, 6]).into_bytes(),
        [9, 8, 7, 6]
    );
    assert_eq!(
        TransferBlob::from_bytes(Vec::new()).into_bytes(),
        Vec::<u8>::new()
    );
}

/// The policy switches report what was set, off by default.
#[test]
fn option_switches_report_their_setting() {
    assert!(!InitiatorOptions::new().enforce_ok_as_delegate());
    assert!(
        InitiatorOptions::new()
            .with_enforce_ok_as_delegate(true)
            .enforce_ok_as_delegate()
    );
    assert!(!AcceptorOptions::new().ignore_acceptor_hostname());
    assert!(
        AcceptorOptions::new()
            .with_ignore_acceptor_hostname(true)
            .ignore_acceptor_hostname()
    );
}

/// An acceptor credential holds its keytab, and an inquiry lists the krb5
/// mechanism.
#[test]
fn keytab_credentials_expose_their_keytab_and_mechanism() -> Result<(), TestError> {
    let credential = Credential::from_keytab(keytab(&[HOST]));
    let keys = credential.keytab().context("the keytab")?;
    assert_eq!(keys.entries().len(), 1);
    assert_eq!(
        credential.inquire().mechanisms(),
        [ObjectIdentifier::krb5()]
    );
    Ok(())
}

/// Application data may be 64 KiB and an address 255 bytes; one byte more is
/// `BindingTooLong`.
#[test]
fn binding_fields_are_bounded() -> Result<(), TestError> {
    assert_eq!(
        ChannelBindings::new(vec![0; 0x1_0000])?
            .application_data()
            .len(),
        0x1_0000
    );
    assert!(matches!(
        ChannelBindings::new(vec![0; 0x1_0001]),
        Err(Gss::BindingTooLong {
            maximum: 0x1_0000,
            actual: 0x1_0001,
            field: _,
        })
    ));
    let bindings = ChannelBindings::new(Vec::new())?;
    drop(bindings.clone().with_initiator_address(2, vec![1; 255])?);
    assert!(matches!(
        bindings.with_initiator_address(2, vec![1; 256]),
        Err(Gss::BindingTooLong {
            maximum: 255,
            actual: 256,
            field: _,
        })
    ));
    Ok(())
}
