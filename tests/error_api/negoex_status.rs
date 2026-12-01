//! The GSS major status of NegoEx errors: the RFC 2744 routine error in bits
//! 16-23 (MIT `negoex_ctx.c`, `negoex_util.c`; todo 29 mutation triage, lane B).

use rskrb5_ng::error::Negoex;

/// Each error class reports its own routine error, shifted into place.
#[test]
fn negoex_errors_report_their_routine_error() {
    assert_eq!(
        [
            Negoex::NoAvailableMechs,
            Negoex::InvalidChecksum,
            Negoex::UnexpectedStep("a step"),
            Negoex::InvalidMessageSignature,
            Negoex::NoVerifyKey,
        ]
        .map(|error| error.major_status()),
        [
            0x0001_0000_u32,
            0x0006_0000,
            0x0008_0000,
            0x0009_0000,
            0x0010_0000
        ]
    );
}
