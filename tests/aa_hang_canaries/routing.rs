//! `advance` of the sans-I/O TGS engine: a KDC error for the service itself.

use std::time::SystemTime;

use rskrb5_ng::{
    client::{
        options::TgsReq,
        principal::Principal,
        stepwise::{StepInput, TicketCreds, TicketOptions},
    },
    error::Client as ClientError,
};

use crate::{
    TestError,
    kdc::{refuse, tgt},
};

/// KDC error code of an unknown server principal.
const KDC_ERR_S_PRINCIPAL_UNKNOWN: i32 = 7;

/// A KDC error answering the request for the service ends the exchange.
///
/// Only the request for a TGT on the configured path is backed off: the same
/// error for the service itself is the answer, and asking again would loop for
/// as long as the KDC refuses.
#[test]
fn a_kdc_error_for_the_service_ends_the_exchange() -> Result<(), TestError> {
    // Given a USER.TEST TGT and a service of the same realm, asked for directly.
    let service = Principal::new("USER.TEST", 2, ["HTTP", "host.user.test"]);
    let options =
        TicketOptions::new(TgsReq::new(SystemTime::now(), 0x0102_0304).with_etypes(vec![18_i32]));
    let mut exchange = TicketCreds::new(tgt("USER.TEST")?, service, options)?;
    let first = exchange.step(StepInput::Start)?;
    // When the KDC refuses it, Then its error ends the exchange.
    let refused = refuse(&mut exchange, &first, KDC_ERR_S_PRINCIPAL_UNKNOWN)?;
    assert!(
        matches!(&refused, Err(ClientError::Kdc(error)) if error.error_code() == KDC_ERR_S_PRINCIPAL_UNKNOWN),
        "{refused:?}"
    );
    Ok(())
}
