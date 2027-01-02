//! Acceptor checks of AP-REQs whose authenticator is built here.
//!
//! The authenticator carries an RFC 4121 section 4.1.1 checksum written byte
//! by byte (`Lgth`, `Bnd`, `Flags`, then MIT's big-endian extension records)
//! and, where a test needs it, MS-KILE `AD-AP-OPTIONS` authorization data
//! nested in `AD-IF-RELEVANT` (MIT `accept_sec_context.c:413-597`).

use core::sync::atomic::{AtomicU32, Ordering};
use std::{env, fs, process, time::SystemTime};

use md5::{Digest as _, Md5};
use rasn::{der, types::Integer};
use rskrb5_ng::{
    ap_req,
    config::Config,
    crypto::{CryptoPolicy, KerberosEtype},
    error::{Crypto, Gss, KrbCred, Service},
    gss::{
        Accepted, Acceptor, AcceptorOptions, ChannelBindings, ContextFlags, CredStore, Credential,
        CredentialUsage, Name, NameType,
    },
    keytab::EncryptionKey,
    service::Validator,
    spnego::Krb5MechToken,
};

use super::{
    context::TestError,
    delegation::nameless_both,
    support::{HOST, REALM, USER, keytab, name, session_key, text, ticket_for, time},
};

/// The GSS checksum type.
const GSS_CHECKSUM: i32 = 0x8003;

/// The context flags `CONF | INTEG`.
const CONF_INTEG: u32 = 0x30;

/// `AD-IF-RELEVANT`.
const AD_IF_RELEVANT: i32 = 1;

/// MS-KILE `AD-AP-OPTIONS`.
const AD_AP_OPTIONS: i32 = 143;

/// The AP option `mutual-required`, bit 2 of the first byte.
const MUTUAL_REQUIRED: u8 = 0x20;

/// A distinct authenticator microsecond per request, so no request replays
/// another.
static CUSEC: AtomicU32 = AtomicU32::new(1);

/// What goes into one AP-REQ.
struct Request {
    /// The channel-binding digest of the checksum.
    bindings: [u8; 16],
    /// The checksum flags.
    flags: u32,
    /// Extension records after the flags: (type, value).
    extensions: Vec<(u32, Vec<u8>)>,
    /// Whether the AP options ask for mutual authentication.
    mutual: bool,
    /// The authenticator's authorization data.
    authorization: Option<rasn_kerberos::AuthorizationData>,
    /// The delegation option's KRB-CRED bytes.
    delegation: Option<Vec<u8>>,
    /// The authenticator's sub-key.
    subkey: Option<EncryptionKey>,
    /// Whether the AP-REQ goes raw (DCE style) instead of framed.
    raw: bool,
}

impl Request {
    /// A request with zero bindings, `CONF | INTEG`, nothing else.
    const fn plain() -> Self {
        Self {
            bindings: [0; 16],
            flags: CONF_INTEG,
            extensions: Vec::new(),
            mutual: false,
            authorization: None,
            delegation: None,
            subkey: None,
            raw: false,
        }
    }

    /// The RFC 4121 checksum bytes.
    fn checksum(&self) -> Result<Vec<u8>, TestError> {
        let mut out = 16_u32.to_le_bytes().to_vec();
        out.extend_from_slice(&self.bindings);
        out.extend_from_slice(&self.flags.to_le_bytes());
        if let Some(credential) = &self.delegation {
            out.extend_from_slice(&1_u16.to_le_bytes());
            out.extend_from_slice(&u16::try_from(credential.len())?.to_le_bytes());
            out.extend_from_slice(credential);
        }
        for (kind, value) in &self.extensions {
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
            out.extend_from_slice(value);
        }
        Ok(out)
    }

    /// The framed AP-REQ token.
    fn token(&self) -> Result<Vec<u8>, TestError> {
        let session = ticket_for(HOST, &[])?;
        let ticket: rasn_kerberos::Ticket = der::decode(session.ticket())?;
        let authenticator = rasn_kerberos::Authenticator {
            authenticator_vno: 5_i32.into(),
            crealm: text(REALM)?,
            cname: name(1, &[USER])?,
            cksum: Some(rasn_kerberos::Checksum {
                r#type: GSS_CHECKSUM,
                checksum: self.checksum()?.into(),
            }),
            cusec: CUSEC.fetch_add(1, Ordering::Relaxed).into(),
            ctime: time(SystemTime::now())?,
            subkey: self
                .subkey
                .as_ref()
                .map(|key| rasn_kerberos::EncryptionKey {
                    r#type: key.etype(),
                    value: key.value().to_vec().into(),
                }),
            seq_number: Some(7),
            authorization_data: self.authorization.clone(),
        };
        let options = rasn_kerberos::ApOptions(rasn_kerberos::KerberosFlags::from_slice(&[
            if self.mutual { MUTUAL_REQUIRED } else { 0 },
            0,
            0,
            0,
        ]));
        let request = ap_req::build_ap_req_with_confounder(
            ticket,
            options,
            &authenticator,
            session.session_key(),
            11,
            None,
            &[0x21; 16],
        )?;
        let der = der::encode(&request)?;
        if self.raw {
            return Ok(der);
        }
        Ok(Krb5MechToken::ap_req(der).encode()?)
    }
}

/// Accept `request` with `options` at an acceptor whose validator holds `policy`.
fn accept_under(
    request: &Request,
    options: AcceptorOptions,
    policy: &CryptoPolicy,
) -> Result<Accepted, Gss> {
    let keys = keytab(&[HOST]);
    let token = request
        .token()
        .map_err(|_fixture| Gss::DefectiveToken("the fixture"))?;
    Acceptor::from_validator(
        Validator::new(&keys).with_crypto_policy(policy.clone()),
        options,
    )
    .accept_sec_context(&token)
}

/// Accept `request` with `options` under the default policy.
fn accept(request: &Request, options: AcceptorOptions) -> Result<Accepted, Gss> {
    accept_under(request, options, &CryptoPolicy::default())
}

/// The RFC 4121 digest of bindings with only application data.
fn digest(data: &[u8]) -> Result<[u8; 16], TestError> {
    let mut hash = Md5::new();
    hash.update([0_u8; 16]);
    hash.update(u32::try_from(data.len())?.to_le_bytes());
    hash.update(data);
    Ok(hash.finalize().into())
}

/// One authorization-data element.
fn element(kind: i32, data: Vec<u8>) -> rasn_kerberos::AuthorizationDataValue {
    rasn_kerberos::AuthorizationDataValue {
        r#type: kind,
        data: data.into(),
    }
}

/// `inner` wrapped in `levels` `AD-IF-RELEVANT` containers.
fn nested(
    inner: rasn_kerberos::AuthorizationData,
    levels: usize,
) -> Result<rasn_kerberos::AuthorizationData, TestError> {
    let mut data = inner;
    for _ in 0..levels {
        data = vec![element(AD_IF_RELEVANT, der::encode(&data)?)];
    }
    Ok(data)
}

/// The `mutual-required` AP option alone makes the context mutual and
/// answers with an AP-REP, as MIT's acceptor adds `GSS_C_MUTUAL_FLAG`.
#[test]
fn the_mutual_required_option_makes_the_context_mutual() -> Result<(), TestError> {
    let mut request = Request::plain();
    let quiet = accept(&request, AcceptorOptions::new())?;
    assert!(quiet.output_token().is_none());
    assert!(
        !quiet
            .context()
            .inquire()
            .flags()
            .contains(ContextFlags::MUTUAL)
    );
    request.mutual = true;
    let answered = accept(&request, AcceptorOptions::new())?;
    assert!(answered.output_token().is_some());
    assert!(
        answered
            .context()
            .inquire()
            .flags()
            .contains(ContextFlags::MUTUAL)
    );
    Ok(())
}

/// A digest that differs from the acceptor's in two bytes by the same bit is
/// another digest; the exact digest binds the context.
#[test]
fn binding_digests_are_compared_whole() -> Result<(), TestError> {
    let options =
        || -> Result<AcceptorOptions, TestError> {
            Ok(AcceptorOptions::new()
                .with_channel_bindings(ChannelBindings::new(b"channel".to_vec())?))
        };
    let mut request = Request::plain();
    request.bindings = digest(b"channel")?;
    let bound = accept(&request, options()?)?;
    assert!(
        bound
            .context()
            .inquire()
            .flags()
            .contains(ContextFlags::CHANNEL_BOUND)
    );
    for index in [0, 1] {
        if let Some(byte) = request.bindings.get_mut(index) {
            *byte ^= 0x01;
        }
    }
    assert!(matches!(
        accept(&request, options()?),
        Err(Gss::BadBindings)
    ));
    Ok(())
}

/// Sixteen extension records are read, a seventeenth is refused.
#[test]
fn checksums_carry_at_most_16_extensions() -> Result<(), TestError> {
    let mut request = Request::plain();
    request.extensions = vec![(0x7f00, vec![1]); 16];
    let _sixteen: Accepted = accept(&request, AcceptorOptions::new())?;
    request.extensions.push((0x7f00, vec![1]));
    assert!(matches!(
        accept(&request, AcceptorOptions::new()),
        Err(Gss::DefectiveChecksum(_))
    ));
    Ok(())
}

/// Authorization data nested eight `AD-IF-RELEVANT` levels deep is searched
/// and, without `AD-AP-OPTIONS`, asserts nothing; nine levels are refused.
#[test]
fn authorization_data_nests_at_most_eight_levels() -> Result<(), TestError> {
    let leaf = vec![element(0x7f01, vec![1, 2, 3])];
    let mut request = Request::plain();
    request.authorization = Some(nested(leaf.clone(), 8)?);
    let _eight: Accepted = accept(&request, AcceptorOptions::new())?;
    request.authorization = Some(nested(leaf, 9)?);
    match accept(&request, AcceptorOptions::new()) {
        Ok(_accepted) => Err("nine levels of AD-IF-RELEVANT are refused".into()),
        Err(_refused) => Ok(()),
    }
}

/// `AD-AP-OPTIONS` with `KERB_AP_OPTIONS_CBT` (0x4000) makes zero bindings a
/// refusal at an acceptor with bindings; other option bits do not.
#[test]
fn only_the_cbt_option_demands_bindings() -> Result<(), TestError> {
    let options =
        || -> Result<AcceptorOptions, TestError> {
            Ok(AcceptorOptions::new()
                .with_channel_bindings(ChannelBindings::new(b"channel".to_vec())?))
        };
    let mut request = Request::plain();
    for (value, refused) in [(0x0000_u32, false), (0x0001, false), (0x4000, true)] {
        request.authorization = Some(nested(
            vec![element(AD_AP_OPTIONS, value.to_le_bytes().to_vec())],
            1,
        )?);
        let result = accept(&request, options()?);
        assert_eq!(
            matches!(result, Err(Gss::BadBindings)),
            refused,
            "{value:#x}"
        );
        assert_eq!(result.is_ok(), !refused, "{value:#x}");
    }
    Ok(())
}

/// A DCE-style acceptor never takes a delegated credential, even a readable
/// one the checksum carries (MIT `accept_sec_context.c:349-352`): it reads the
/// KRB-CRED and drops it (FU-GSS-P20).
#[test]
fn dce_contexts_take_no_delegation() -> Result<(), TestError> {
    let mut request = Request::plain();
    request.flags = ContextFlags::CONF
        .union(ContextFlags::INTEG)
        .union(ContextFlags::MUTUAL)
        .union(ContextFlags::DELEG)
        .union(ContextFlags::DCE_STYLE)
        .bits();
    request.mutual = true;
    request.delegation = Some(credentials_message(
        vec![forwarded(USER, &["krbtgt", REALM], 18)?],
        Some(&session_key()),
    )?);
    request.raw = true;
    let accepted = accept(&request, AcceptorOptions::new())?;
    let flags = accepted.context().inquire().flags();
    assert!(flags.contains(ContextFlags::DCE_STYLE));
    assert!(!flags.contains(ContextFlags::DELEG));
    assert!(accepted.context().delegated_credential().is_none());
    Ok(())
}

/// An AP-REQ refused after its validation is then a replay.
///
/// A framed token that asks for DCE style is refused once the replay store
/// holds it, so the same token is refused as a replay, not as the defect again.
#[test]
fn a_refused_framed_dce_ap_req_is_then_a_replay() -> Result<(), TestError> {
    let mut request = Request::plain();
    request.flags = ContextFlags::CONF
        .union(ContextFlags::INTEG)
        .union(ContextFlags::DCE_STYLE)
        .bits();
    let token = request.token()?;
    let keys = keytab(&[HOST]);
    let mut acceptor = Acceptor::from_validator(Validator::new(&keys), AcceptorOptions::new());
    assert!(matches!(
        acceptor.accept_sec_context(&token),
        Err(Gss::DefectiveToken(_))
    ));
    assert!(matches!(
        acceptor.accept_sec_context(&token),
        Err(Gss::Service(Service::Replay))
    ));
    Ok(())
}

/// The initiator's sub-key of the delegation tests.
fn initiator_subkey() -> EncryptionKey {
    EncryptionKey::new(18, vec![0x3c; 32])
}

/// The encrypted part of a KRB-CRED that carries `ticket_info` and the Microseconds INTEGER `usec`.
fn credential_part(
    ticket_info: Vec<rasn_kerberos::KrbCredInfo>,
    usec: Option<i32>,
) -> rasn_kerberos::EncKrbCredPart {
    rasn_kerberos::EncKrbCredPart {
        ticket_info,
        nonce: None,
        timestamp: None,
        usec: usec.map(Integer::from),
        sender_address: None,
        recipient_address: None,
    }
}

/// A KRB-CRED of `tickets` whose encrypted part is `part`, sealed under `key` (key usage 14, zero
/// confounder), or carrying the cleartext `part` under the null etype when `key` is `None`.
fn credential_message(
    part: &rasn_kerberos::EncKrbCredPart,
    tickets: Vec<rasn_kerberos::Ticket>,
    key: Option<&EncryptionKey>,
) -> Result<Vec<u8>, TestError> {
    let plain = der::encode(part)?;
    let enc_part = match key {
        Some(sealing) => rasn_kerberos::EncryptedData {
            etype: sealing.etype(),
            kvno: None,
            cipher: KerberosEtype::from_etype_id(sealing.etype())
                .ok_or("the etype of the key")?
                .encrypt_message_with_confounder(sealing.value(), &plain, 14, &[0; 16])?
                .into(),
        },
        None => rasn_kerberos::EncryptedData {
            etype: 0,
            kvno: None,
            cipher: plain.into(),
        },
    };
    let message = rasn_kerberos::KrbCred {
        pvno: Integer::from(5_i32),
        msg_type: Integer::from(22_i32),
        tickets,
        enc_part,
    };
    Ok(der::encode(&message)?)
}

/// A KRB-CRED without tickets whose encrypted part holds the Microseconds INTEGER `usec`,
/// sealed under `key` (key usage 14, zero confounder).
fn sealed_credential(usec: i32, key: &EncryptionKey) -> Result<Vec<u8>, TestError> {
    credential_message(
        &credential_part(Vec::new(), Some(usec)),
        Vec::new(),
        Some(key),
    )
}

/// One forwarded credential: the ticket (its encrypted part of `ticket_etype`, 16 zero bytes) and
/// the ticket information of `client` for the server `server`, whose session key is AES256.
fn forwarded(
    client: &str,
    server: &[&str],
    ticket_etype: i32,
) -> Result<(rasn_kerberos::KrbCredInfo, rasn_kerberos::Ticket), TestError> {
    let info = rasn_kerberos::KrbCredInfo {
        key: rasn_kerberos::EncryptionKey {
            r#type: 18,
            value: vec![0x31; 32].into(),
        },
        prealm: Some(text(REALM)?),
        pname: Some(name(1, &[client])?),
        flags: None,
        auth_time: None,
        start_time: None,
        end_time: None,
        renew_till: None,
        srealm: Some(text(REALM)?),
        sname: Some(name(2, server)?),
        caddr: None,
    };
    let ticket = rasn_kerberos::Ticket {
        tkt_vno: Integer::from(5_i32),
        realm: text(REALM)?,
        sname: name(2, server)?,
        enc_part: rasn_kerberos::EncryptedData {
            etype: ticket_etype,
            kvno: None,
            cipher: vec![0_u8; 16].into(),
        },
    };
    Ok((info, ticket))
}

/// A KRB-CRED of the `credentials`, sealed under `key` or, with `None`, in the clear.
fn credentials_message(
    credentials: Vec<(rasn_kerberos::KrbCredInfo, rasn_kerberos::Ticket)>,
    key: Option<&EncryptionKey>,
) -> Result<Vec<u8>, TestError> {
    let (infos, tickets) = credentials.into_iter().unzip();
    credential_message(&credential_part(infos, None), tickets, key)
}

/// A request that delegates `credential`, the authenticator carrying `subkey`.
fn delegation(credential: Vec<u8>, subkey: Option<EncryptionKey>) -> Request {
    let mut request = Request::plain();
    request.flags = ContextFlags::CONF
        .union(ContextFlags::INTEG)
        .union(ContextFlags::DELEG)
        .bits();
    request.delegation = Some(credential);
    request.subkey = subkey;
    request
}

/// The refusal of a request that delegates `credential`, the authenticator carrying `subkey`.
fn delegating(credential: Vec<u8>, subkey: Option<EncryptionKey>) -> Option<Gss> {
    accept(&delegation(credential, subkey), AcceptorOptions::new()).err()
}

/// A delegated KRB-CRED that opened under a key and is then refused reports that refusal
/// (FU-MSG-P09).
///
/// It does so whichever of the two keys opened it and whether or not the authenticator carried
/// a sub-key (MIT `krb5_rd_cred` returns the decode error of the key that opened it,
/// `rd_cred.c:58-69`): the failure of the key tried after it must not replace it.
#[test]
fn a_delegated_credential_refused_after_it_authenticated_reports_its_own_error()
-> Result<(), TestError> {
    for (opener, subkey) in [
        (session_key(), None),
        (session_key(), Some(initiator_subkey())),
        (initiator_subkey(), Some(initiator_subkey())),
    ] {
        let refusal = delegating(sealed_credential(1_000_000, &opener)?, subkey.clone());
        assert!(
            matches!(
                &refusal,
                Some(Gss::DelegatedCredential(KrbCred::InvalidMessage {
                    field: "usec",
                    expected: 999_999_i32,
                    actual: _
                }))
            ),
            "opened by {opener:?}, sub-key {subkey:?}: {refusal:?}"
        );
    }
    Ok(())
}

/// The neighbours of the refusal above (FU-MSG-P09).
///
/// Both ends of the Microseconds range open under either key and reach the credential check. A
/// message that opens under no key reports the failure of the key tried last, the session key
/// (MIT's order tries the sub-key first), whatever the sub-key's enctype: the integrity failure
/// for a message of the session key's enctype, `KeyEtypeMismatch` for one of another enctype.
#[test]
fn the_delegated_key_trial_opens_under_either_key_and_ends_in_an_integrity_failure()
-> Result<(), TestError> {
    for opener in [session_key(), initiator_subkey()] {
        for usec in [0_i32, 999_999_i32] {
            let refusal = delegating(sealed_credential(usec, &opener)?, Some(initiator_subkey()));
            assert!(
                matches!(&refusal, Some(Gss::DefectiveToken(_))),
                "opened by {opener:?}, usec {usec}: {refusal:?}"
            );
        }
    }
    let stranger = EncryptionKey::new(18, vec![0x77; 32]);
    for subkey in [
        None,
        Some(initiator_subkey()),
        Some(EncryptionKey::new(17, vec![0x22; 16])),
    ] {
        let refusal = delegating(sealed_credential(5, &stranger)?, subkey.clone());
        assert!(
            matches!(&refusal, Some(Gss::DelegatedCredential(KrbCred::Crypto(_)))),
            "sub-key {subkey:?}: {refusal:?}"
        );
    }
    let other_etype = EncryptionKey::new(17, vec![0x44; 16]);
    for subkey in [
        None,
        Some(initiator_subkey()),
        Some(EncryptionKey::new(17, vec![0x22; 16])),
    ] {
        let refusal = delegating(sealed_credential(5, &other_etype)?, subkey.clone());
        assert!(
            matches!(
                &refusal,
                Some(Gss::DelegatedCredential(KrbCred::KeyEtypeMismatch {
                    key_etype: 18_i32,
                    encrypted_data_etype: 17_i32
                }))
            ),
            "sub-key {subkey:?}: {refusal:?}"
        );
    }
    Ok(())
}

/// The delegated credential holds the first credential of the KRB-CRED and no other (FU-GSS-P13).
///
/// MIT's `rd_and_store_for_creds` initializes the cache for `creds[0]->client`, stores
/// `creds[0]` and frees the rest (`accept_sec_context.c:213-217`, `:264-265`). Ticket selection
/// never looks at the client, so a second credential held under the first one's name would let a
/// context initiated with the delegated credential authenticate as its client.
#[test]
fn the_delegated_credential_holds_the_first_credential_only() -> Result<(), TestError> {
    for (first, second) in [
        ((USER, &["krbtgt", REALM][..]), ("bob", &["HTTP", HOST][..])),
        (("bob", &["HTTP", HOST][..]), (USER, &["krbtgt", REALM][..])),
    ] {
        let credential = credentials_message(
            vec![
                forwarded(first.0, first.1, 18)?,
                forwarded(second.0, second.1, 18)?,
            ],
            Some(&session_key()),
        )?;
        let accepted = accept(&delegation(credential, None), AcceptorOptions::new())?;
        let delegated = accepted
            .context()
            .delegated_credential()
            .ok_or("a delegated credential")?;
        let cache = delegated.ccache().ok_or("the delegated cache")?;
        assert_eq!(cache.default_principal().components, [first.0]);
        let held: Vec<_> = cache
            .credentials()
            .iter()
            .map(|entry| {
                (
                    entry.client().components.clone(),
                    entry.server().components.clone(),
                )
            })
            .collect();
        assert_eq!(
            held,
            [(
                vec![first.0.to_owned()],
                first
                    .1
                    .iter()
                    .map(|part| (*part).to_owned())
                    .collect::<Vec<_>>()
            )],
            "the first credential, in the order of the KRB-CRED"
        );
    }
    Ok(())
}

/// A delegated KRB-CRED in the clear (etype 0) is refused, with or without a sub-key.
///
/// MIT retries `krb5_rd_cred` with a fresh authentication context that holds no keys when the
/// keyed read fails (`accept_sec_context.c:199-206`) and so accepts an unencrypted KRB-CRED. This
/// acceptor does not (MIT-gss-6, FU-TST-P25): the same credential sealed under the session key
/// is accepted, and the refusal reports the key tried last, the session key, against etype 0.
#[test]
fn a_cleartext_delegated_credential_is_refused() -> Result<(), TestError> {
    let alice = || forwarded(USER, &["krbtgt", REALM], 18);
    let sealed = credentials_message(vec![alice()?], Some(&session_key()))?;
    assert!(delegating(sealed, None).is_none());
    for subkey in [
        None,
        Some(initiator_subkey()),
        Some(EncryptionKey::new(17, vec![0x22; 16])),
    ] {
        let refusal = delegating(credentials_message(vec![alice()?], None)?, subkey.clone());
        assert!(
            matches!(
                &refusal,
                Some(Gss::DelegatedCredential(KrbCred::KeyEtypeMismatch {
                    key_etype: 18_i32,
                    encrypted_data_etype: 0_i32
                }))
            ),
            "sub-key {subkey:?}: {refusal:?}"
        );
    }
    Ok(())
}

/// The delegated credential is imported under the acceptor's own policy, ticket by ticket
/// (FU-TST-P26).
///
/// The default policy refuses an RC4 ticket and a validator narrowed to AES256 refuses an AES128
/// one, so the validator's policy (not the default) and the checked import (not the raw
/// conversion) each decide a case here; an AES256 ticket is admitted by both.
#[test]
fn a_delegated_credential_is_imported_under_the_acceptors_policy() -> Result<(), TestError> {
    let config = Config::parse("[libdefaults]\npermitted_enctypes = aes256-cts-hmac-sha1-96\n")?;
    let narrow = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
    for (policy, ticket_etype, refused) in [
        (CryptoPolicy::default(), 23_i32, true),
        (CryptoPolicy::default(), 18_i32, false),
        (narrow.clone(), 17_i32, true),
        (narrow, 18_i32, false),
    ] {
        let credential = credentials_message(
            vec![forwarded(USER, &["krbtgt", REALM], ticket_etype)?],
            Some(&session_key()),
        )?;
        let result = accept_under(
            &delegation(credential, None),
            AcceptorOptions::new(),
            &policy,
        );
        assert_eq!(
            matches!(result, Err(Gss::DelegatedCredential(_))),
            refused,
            "ticket etype {ticket_etype}"
        );
        assert_eq!(result.is_ok(), !refused, "ticket etype {ticket_etype}");
    }
    Ok(())
}

/// An acceptor credential of `HTTP/<HOST>` that has a name and can also initiate, acquired from
/// a keytab file in a scratch directory of this process that is removed again.
fn named_both() -> Result<Credential, TestError> {
    let directory = env::temp_dir().join(format!("gss-forged-both-{}", process::id()));
    fs::create_dir_all(&directory)?;
    let path = directory.join("service.keytab");
    keytab(&[HOST]).save(&path)?;
    let file = format!("FILE:{}", path.display());
    let store = CredStore::new()
        .with("client_keytab", &file)?
        .with("keytab", &file)?;
    let own = Name::import(
        format!("HTTP/{HOST}@{REALM}").as_bytes(),
        NameType::Principal,
    )?;
    let both = Credential::acquire_cred_from(Some(&own), CredentialUsage::Both, &store);
    fs::remove_dir_all(&directory)?;
    Ok(both?)
}

/// The variant of a KRB-CRED refusal.
fn krb_cred_variant(refusal: &KrbCred) -> &'static str {
    if matches!(
        refusal,
        KrbCred::Decode {
            target: _,
            message: _
        }
    ) {
        "Decode"
    } else if matches!(refusal, KrbCred::Crypto(Crypto::Policy(_))) {
        "Crypto Policy"
    } else if matches!(refusal, KrbCred::Crypto(Crypto::IntegrityCheckFailed)) {
        "Crypto IntegrityCheckFailed"
    } else if matches!(
        refusal,
        KrbCred::InvalidMessage {
            field: "tkt-vno",
            expected: 5_i32,
            actual
        } if actual == "4"
    ) {
        "InvalidMessage tkt-vno"
    } else {
        "another"
    }
}

/// What an accept gave: the refusal's variant, or the `DELEG` flag and the delegated credential.
fn outcome(result: &Result<Accepted, Gss>) -> String {
    match result {
        Ok(accepted) => {
            let context = accepted.context();
            let delegated = context.delegated_credential().map(|credential| {
                (
                    credential.inquire().usage(),
                    credential.impersonator().is_some(),
                )
            });
            format!(
                "accepted, DELEG {}, delegated {delegated:?}",
                context.inquire().flags().contains(ContextFlags::DELEG)
            )
        }
        Err(Gss::DelegatedCredential(refusal)) => {
            format!("DelegatedCredential {}", krb_cred_variant(refusal))
        }
        Err(Gss::DefectiveToken(_)) => "DefectiveToken".to_owned(),
        Err(Gss::NoCredential(_)) => "NoCredential".to_owned(),
        Err(other) => format!("another refusal {other:?}"),
    }
}

/// FU-GSS-P20: a DCE-style first leg reads the delegated KRB-CRED exactly as the framed accept
/// does and refuses the same options with the same errors, then drops what it read.
///
/// MIT's `process_checksum` runs on every first leg (`accept_sec_context.c:841-848`) and reads
/// the option through `rd_and_store_for_creds` (`:571-577`), which fails when no read of the
/// KRB-CRED succeeds (`:199-206`); a DCE-style first leg returns no delegated credential and no
/// `DELEG` flag (`:349-352`, `:1086-1087`). The table runs every acceptor credential kind over
/// no option, a readable KRB-CRED, an option that is no KRB-CRED, a KRB-CRED without credentials,
/// one no key opens, one whose RC4 ticket the default policy refuses, one whose ticket's
/// `tkt-vno` is 4, which MIT refuses while it decodes the KRB-CRED (`asn1_k_encode.c:30`, `:360`,
/// `asn1_encode.c:1229-1230`), and one whose first credential names a client without name
/// components, which this acceptor refuses and MIT accepts (`rd_cred.c:101`,
/// `accept_sec_context.c:213-217`).
#[test]
fn dce_and_framed_accepts_refuse_the_same_delegations() -> Result<(), TestError> {
    let alice = || forwarded(USER, &["krbtgt", REALM], 18);
    let stranger = EncryptionKey::new(18, vec![0x77; 32]);
    let options = [
        ("no option", None),
        (
            "a readable KRB-CRED",
            Some(credentials_message(vec![alice()?], Some(&session_key()))?),
        ),
        ("no KRB-CRED", Some(vec![0x76, 0x00])),
        (
            "no credential",
            Some(credentials_message(Vec::new(), Some(&session_key()))?),
        ),
        ("no key opens", Some(sealed_credential(5, &stranger)?)),
        (
            "an RC4 ticket",
            Some(credentials_message(
                vec![forwarded(USER, &["krbtgt", REALM], 23)?],
                Some(&session_key()),
            )?),
        ),
        ("a ticket of tkt-vno 4", {
            let (info, mut ticket) = alice()?;
            ticket.tkt_vno = Integer::from(4_i32);
            Some(credentials_message(
                vec![(info, ticket)],
                Some(&session_key()),
            )?)
        }),
        ("a client without name components", {
            let (mut info, ticket) = alice()?;
            info.pname = Some(name(1, &[])?);
            Some(credentials_message(
                vec![(info, ticket)],
                Some(&session_key()),
            )?)
        }),
    ];
    let kinds = [
        ("keytab only", Credential::from_keytab(keytab(&[HOST]))),
        ("named Both", named_both()?),
        ("nameless Both", nameless_both()?),
    ];
    let mut table = Vec::new();
    for (kind, own) in &kinds {
        for (option, credential) in &options {
            for dce in [false, true] {
                let mut request = Request::plain();
                let mut flags = ContextFlags::CONF.union(ContextFlags::INTEG);
                if credential.is_some() {
                    flags = flags.union(ContextFlags::DELEG);
                }
                if dce {
                    flags = flags
                        .union(ContextFlags::MUTUAL)
                        .union(ContextFlags::DCE_STYLE);
                }
                request.flags = flags.bits();
                request.mutual = dce;
                request.raw = dce;
                request.delegation.clone_from(credential);
                let result = Acceptor::new(own, AcceptorOptions::new())?
                    .accept_sec_context(&request.token()?);
                let style = if dce { "DCE" } else { "framed" };
                table.push(format!(
                    "{kind} | {option} | {style} | {}",
                    outcome(&result)
                ));
            }
        }
    }
    let refused = |style: &str| -> Vec<String> {
        table
            .iter()
            .filter(|row| row.contains(&format!("| {style} |")) && !row.contains("| accepted"))
            .map(|row| row.replace(&format!("| {style} |"), "|"))
            .collect()
    };
    assert_eq!(
        refused("framed"),
        refused("DCE"),
        "the refused set and errors"
    );
    assert_eq!(table, expected_delegations());
    Ok(())
}

/// The outcomes `dce_and_framed_accepts_refuse_the_same_delegations` expects, in its order.
fn expected_delegations() -> Vec<String> {
    let none = "accepted, DELEG false, delegated None";
    let tgt = "accepted, DELEG true, delegated Some((Initiate, false))";
    let proxy = "accepted, DELEG true, delegated Some((Initiate, true))";
    let mut expected = Vec::new();
    for kind in ["keytab only", "named Both", "nameless Both"] {
        let [framed_none, dce_none] = match kind {
            "keytab only" => [none, none],
            "named Both" => [proxy, none],
            _ => ["NoCredential", "NoCredential"],
        };
        for (option, framed, dce) in [
            ("no option", framed_none, dce_none),
            ("a readable KRB-CRED", tgt, none),
            (
                "no KRB-CRED",
                "DelegatedCredential Decode",
                "DelegatedCredential Decode",
            ),
            ("no credential", "DefectiveToken", "DefectiveToken"),
            (
                "no key opens",
                "DelegatedCredential Crypto IntegrityCheckFailed",
                "DelegatedCredential Crypto IntegrityCheckFailed",
            ),
            (
                "an RC4 ticket",
                "DelegatedCredential Crypto Policy",
                "DelegatedCredential Crypto Policy",
            ),
            (
                "a ticket of tkt-vno 4",
                "DelegatedCredential InvalidMessage tkt-vno",
                "DelegatedCredential InvalidMessage tkt-vno",
            ),
            (
                "a client without name components",
                "NoCredential",
                "NoCredential",
            ),
        ] {
            expected.push(format!("{kind} | {option} | framed | {framed}"));
            expected.push(format!("{kind} | {option} | DCE | {dce}"));
        }
    }
    expected
}
