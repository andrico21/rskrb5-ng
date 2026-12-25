//! The engine-facing side of [`Exchange`].
//!
//! One PA-PK-AS-REQ, then the reply key from the KDC's PA-PK-AS-REP (MIT
//! 1.22.2 `pkinit_clnt.c:71-171` `pa_pkinit_gen_req` and `:494-644`
//! `pkinit_as_rep_parse`).

use core::fmt;
use std::time::SystemTime;

use zeroize::Zeroizing;

use super::{Credential, DhGroup, Exchange, ops};
use crate::{client::principal::Principal, error::Pkinit as Error, keytab::EncryptionKey};

/// The state between the request and the reply: the group, the client's
/// ephemeral private value (erased when dropped) and the authenticator nonce.
pub(crate) type Pending = (DhGroup, Zeroizing<Vec<u8>>, u32);

/// What a request needs from the engine.
pub(crate) struct RequestInput<'input> {
    /// The request's client.
    pub client: &'input Principal,
    /// The DER KDC-REQ-BODY the authenticator checksums.
    pub body: &'input [u8],
    /// The request nonce, reused in the authenticator as MIT does.
    pub nonce: u32,
    /// The client time: whole seconds and microseconds.
    pub time: (SystemTime, u32),
    /// The KDC's freshness token, if it offered one (RFC 8070).
    pub freshness: Option<&'input [u8]>,
}

impl fmt::Debug for RequestInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestInput")
            .field("client", self.client)
            .field("body_bytes", &self.body.len())
            .field("nonce", &self.nonce)
            .field("time", &self.time)
            .field("freshness_bytes", &self.freshness.map(<[u8]>::len))
            .finish()
    }
}

/// What a reply needs from the engine.
pub(crate) struct ReplyInput<'input> {
    /// The DER PA-PK-AS-REP.
    pub pk_as_rep: &'input [u8],
    /// The DER AS-REQ as sent (after any FAST armoring).
    pub request: &'input [u8],
    /// The request's client.
    pub client: &'input Principal,
    /// The request's server.
    pub server: &'input Principal,
    /// The AS-REP's enctype.
    pub etype: i32,
    /// The time of the check.
    pub now: SystemTime,
}

impl fmt::Debug for ReplyInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplyInput")
            .field("pk_as_rep_bytes", &self.pk_as_rep.len())
            .field("request_bytes", &self.request.len())
            .field("client", self.client)
            .field("server", self.server)
            .field("etype", &self.etype)
            .field("now", &self.now)
            .finish()
    }
}

/// The PA-PK-AS-REQ value for one request and the state its reply needs (the
/// engine keeps it).
///
/// # Errors
/// Returns [`Error::Unavailable`] without the leaf, [`Error::Provider`] for a failure of the
/// identity provider or of the signer, and [`Error::Random`] and [`Error::Malformed`] for a key
/// generation or an encoding that fails. [`Error::Malformed`] is also returned for an identity
/// certificate that is no canonical DER X.509 certificate (`Identity::new` checks the number and
/// the size of the certificates only; the PEM constructors refuse a certificate that does not
/// decode, so one of theirs reaches this check only when it decodes but is not canonical).
pub(crate) fn request(
    exchange: &Exchange,
    input: &RequestInput<'_>,
) -> Result<(Vec<u8>, Pending), Error> {
    let supplied;
    let identity = match &exchange.credential {
        Credential::Identity(identity) => Some(identity),
        Credential::Provider(provider) => {
            supplied = provider.identity(input.client).map_err(Error::Provider)?;
            Some(&supplied)
        }
        Credential::Anonymous => None,
    };
    let group = exchange.policy.group();
    let (value, ephemeral) = ops::request(identity, group, input)?;
    Ok((value, (group, ephemeral, input.nonce)))
}

/// The reply key from the KDC's PA-PK-AS-REP for the request that left
/// `pending`; the ephemeral key is consumed.
///
/// # Errors
/// Returns [`Error::Unavailable`] without the leaf, [`Error::TooLarge`] for a reply over
/// [`MAX_MESSAGE_BYTES`](super::MAX_MESSAGE_BYTES), [`Error::Policy`] for the removed RSA
/// key-transport reply, [`Error::NonceMismatch`] for a nonce that is not the request's and
/// [`Error::PublicValue`] for an invalid key-agreement public value.
///
/// [`Error::Malformed`] is returned for a reply that is no DER PA-PK-AS-REP or carries a server DH
/// nonce, for a signed content that is no DER `KDCDHKeyInfo`, for a `SignedData` that does not
/// decode or breaks a rule of its verification (another content type, no encapsulated content, no
/// signer or more than one, no signed attributes, a content-type or message-digest attribute that
/// is missing, repeated, has not exactly one value or does not decode, signature and digest
/// algorithms that disagree), for a trust anchor or intermediate that is no canonical DER
/// certificate and for a trust CRL that is no DER CRL.
/// [`Error::UnsupportedAlgorithm`] is returned for a signature or digest algorithm of the signer
/// that the scheme does not use, for a signer key the scheme cannot use (under an ECDSA algorithm a
/// key whose SPKI algorithm is not `id-ecPublicKey` or that is no P-256 or P-384 EC key; under an
/// RSA one a key whose SPKI algorithm is not `rsaEncryption` (an `id-RSASSA-PSS` key included) or
/// that the `rsa` crate does not take: an `rsaEncryption` key whose parameters are not NULL (absent
/// included), no RSA key, a modulus that is even or has fewer than 1,024 or more than 8,192 bits,
/// or a public exponent that is even, below 2 or above 2^33 - 1), for an unknown KDF and for an
/// unimplemented enctype.
/// [`Error::TooMany`] is returned for more than [`MAX_CERTIFICATES`](super::MAX_CERTIFICATES)
/// certificates in the signed set and for more than 1,024 configured anchors or intermediates, and
/// [`Error::Signature`] for a content whose digest differs from the signed one, a content-type
/// attribute that names another content type than the encapsulated one, a signature that does
/// not verify and an EC signer key whose point does not decode. The certificate errors
/// ([`Error::Certificate`], [`Error::Revoked`], [`Error::RevocationUnknown`], [`Error::KdcName`]
/// and [`Error::KeyPurpose`]) refuse the KDC's certificate; [`Error::Certificate`] also refuses an
/// RSA signer key of 1,024 bits or more but fewer than [`MIN_RSA_BITS`](super::MIN_RSA_BITS).
pub(crate) fn reply_key(
    exchange: &Exchange,
    (group, ephemeral, nonce): Pending,
    input: &ReplyInput<'_>,
) -> Result<EncryptionKey, Error> {
    ops::reply(
        (group, &ephemeral),
        nonce,
        (&exchange.trust, &exchange.policy),
        input,
    )
}

/// Check a fully anonymous reply (RFC 6112 section 7).
///
/// MIT `get_in_tkt.c:139-203` `verify_anonymous`: the session key must be
/// `KRB-FX-CF2(kdc_key, reply_key, "PKINIT", "KEYEXCHANGE")` with the KDC
/// key of `PA-PKINIT-KX`.
///
/// # Errors
/// Returns [`Error::Unavailable`] without the leaf for a reply with PA-PKINIT-KX (pinned by
/// `anonymous_reply_check_is_unavailable_without_the_leaf`). Returns [`Error::Anonymous`] for a
/// reply without PA-PKINIT-KX (with or without the leaf), a PA-PKINIT-KX that is no DER
/// `EncryptedData`, is not in the reply key's enctype, does not decrypt (also under a reply key
/// whose length does not fit its enctype) or holds no key, and a session key that is not the key
/// exchange (another value or another enctype); [`Error::UnsupportedAlgorithm`] for a reply key
/// or a key of the PA-PKINIT-KX of no implemented enctype and [`Error::Crypto`] for a reply key
/// or a key of the PA-PKINIT-KX of an enctype that the policy rejects for good (single DES,
/// RC4-EXP and the raw DES3 types: enctypes 1 to 6, 8 and 24) and for a key of the PA-PKINIT-KX
/// whose length does not fit its enctype.
pub(crate) fn verify_anonymous(
    kx: Option<&[u8]>,
    reply_key: &EncryptionKey,
    session_key: &EncryptionKey,
) -> Result<(), Error> {
    let value = kx.ok_or(Error::Anonymous {
        reason: "the reply has no PA-PKINIT-KX",
    })?;
    ops::verify_anonymous(value, reply_key, session_key)
}
