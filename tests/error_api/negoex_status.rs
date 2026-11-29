//! The GSS major status of NegoEx errors: the RFC 2744 routine error in bits
//! 16-23 (MIT `negoex_ctx.c`, `negoex_util.c`; todo 29 mutation triage, lane B).

use rskrb5_ng::error::Negoex;

/// Each error class reports its own routine error, shifted into place.
#[test]
fn negoex_errors_report_their_routine_error() {
    let cases = [
        (Negoex::NoAvailableMechs, 0x0001_0000_u32),
        (Negoex::InvalidChecksum, 0x0006_0000),
        (Negoex::UnexpectedStep("a step"), 0x0008_0000),
        (Negoex::InvalidMessageSignature, 0x0009_0000),
        (Negoex::NoVerifyKey, 0x0010_0000),
    ];
    for (error, major) in cases {
        assert_eq!(error.major_status(), major, "{error:?}");
    }
}
