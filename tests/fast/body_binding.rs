//! A mechanism answers the request body the KDC receives.
//!
//! Under FAST with `canonicalize` the armor sets that option in the body it sends; MIT encodes
//! the body its mechanisms bind to after the option is set (`get_in_tkt.c:922-930,1283-1285`),
//! and the KDC checks them against the inner body (`kdc_preauth.c:398-401`).

extern crate alloc;

use alloc::sync::Arc;
use core::slice;
use std::sync::Mutex;

use rasn::der;
use rskrb5_ng::{
    Config,
    client::{
        principal::Principal,
        stepwise::{ArmorRequest, ArmoredExchange, ArmoredReply, InitCreds, InitCredsOptions},
    },
    crypto::CryptoPolicy,
    extensions::{ClientPreauth, Extension, PreauthInput, PreauthState, ProviderError, Registry},
    preauth::fast::{Exchange, Policy},
};
use zeroize::Zeroizing;

use super::{
    exchange::{armored, drive, keytab, options},
    kdc::{CLIENT, Kdc, REALM, TestError},
};

/// The PA type the registered mechanism answers.
pub(crate) const MECHANISM_TYPE: i32 = 1000;

/// The bodies a mechanism was asked to bind to, shared with the test.
pub(crate) type Bound = Arc<Mutex<Vec<Vec<u8>>>>;

/// A mechanism that records the body it is given and answers with a marker.
pub(crate) struct Recorder(Bound);

impl Recorder {
    /// A mechanism that records into `bound`.
    pub(crate) const fn new(bound: Bound) -> Self {
        Self(bound)
    }
}

impl PreauthState for Recorder {
    fn process(
        &mut self,
        input: &PreauthInput<'_>,
    ) -> Result<Vec<rasn_kerberos::PaData>, ProviderError> {
        self.0
            .lock()
            .map_err(|_poisoned| ProviderError::from("the recorder is poisoned"))?
            .push(input.request_body.to_vec());
        Ok(vec![rasn_kerberos::PaData {
            r#type: input.pa_type,
            value: b"marker".to_vec().into(),
        }])
    }
}

impl ClientPreauth for Recorder {
    fn id(&self) -> &'static str {
        "recorder"
    }

    fn pa_types(&self) -> &[i32] {
        &[MECHANISM_TYPE]
    }

    fn start(&self) -> Box<dyn PreauthState> {
        Box::new(Self(Arc::clone(&self.0)))
    }
}

/// Whether the body has the `canonicalize` KDC option (bit 15).
fn canonicalizes(body: &[u8]) -> Result<bool, TestError> {
    let decoded: rasn_kerberos::KdcReqBody = der::decode(body)?;
    Ok(decoded.kdc_options.0.get(15).is_some_and(|bit| *bit))
}

/// An armor that wraps like the built-in one but does not expose its key.
///
/// The seam's `armor_key` defaults to `None`: an extension armor need not publish its key.
struct Keyless<'exchange>(&'exchange mut Exchange);

impl ArmoredExchange for Keyless<'_> {
    fn armor_request(
        &mut self,
        request: &ArmorRequest<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        self.0.armor_request(request)
    }

    fn unwrap_reply(&mut self, reply: &[u8]) -> Result<ArmoredReply, ProviderError> {
        self.0.unwrap_reply(reply)
    }
}

/// Run an armored exchange whose mechanism records the body it binds to; returns the bound
/// bodies and the body the KDC received in the answering request.
fn bound_and_received(
    canonicalize: bool,
    keyless: bool,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), TestError> {
    let mut kdc = Kdc::offering(MECHANISM_TYPE);
    let mut fast = armored(&kdc, Policy::Required)?;
    let recorded = Bound::default();
    let config = Config::new();
    let policy = CryptoPolicy::from_libdefaults(&config.libdefaults)?;
    let mut registry = Registry::new();
    registry.register(Extension::ClientPreauth(Arc::new(Recorder::new(
        Arc::clone(&recorded),
    ))))?;
    let options: InitCredsOptions =
        options(canonicalize).with_preferred_preauth_types(vec![MECHANISM_TYPE]);
    let unarmored = InitCreds::with_keytab(Principal::user(REALM, CLIENT), keytab(&kdc), options);
    let mut exchange = if keyless {
        unarmored.with_armor(Keyless(&mut fast))
    } else {
        unarmored.with_armor(&mut fast)
    }
    .with_preauth(registry.preauth_session(&config, &policy));
    drop(drive(&mut kdc, &mut exchange)?);

    let bound = recorded
        .lock()
        .map_err(|_poisoned| "the recorder is poisoned")?
        .clone();
    let received = kdc
        .inner_bodies()
        .get(1)
        .ok_or("the answering request")?
        .clone();
    Ok((bound, received))
}

/// The mechanism binds to the inner body the KDC received, with and without `canonicalize`.
#[test]
fn a_mechanism_binds_to_the_body_the_kdc_receives() -> Result<(), TestError> {
    for canonicalize in [false, true] {
        let (bound, received) = bound_and_received(canonicalize, false)?;
        assert_eq!(
            canonicalizes(&received)?,
            canonicalize,
            "the KDC sees canonicalize={canonicalize}"
        );
        assert_eq!(
            bound.as_slice(),
            slice::from_ref(&received),
            "the bound body is the received one, canonicalize={canonicalize}"
        );
    }
    Ok(())
}

/// An armor that does not expose its key is bound to the body it actually sent.
///
/// The engine reads what the armor sent instead of predicting it from `armor_key`.
#[test]
fn a_keyless_armor_binds_to_the_body_the_kdc_receives() -> Result<(), TestError> {
    for canonicalize in [false, true] {
        let (bound, received) = bound_and_received(canonicalize, true)?;
        assert_eq!(
            canonicalizes(&received)?,
            canonicalize,
            "the KDC sees canonicalize={canonicalize}"
        );
        assert_eq!(
            bound.as_slice(),
            slice::from_ref(&received),
            "the bound body is the received one, canonicalize={canonicalize}"
        );
    }
    Ok(())
}
