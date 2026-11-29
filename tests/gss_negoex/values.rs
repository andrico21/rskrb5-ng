//! The values the `NegoEx` types report.
//!
//! Provider failures, mechanism requests and steps, the scheme and
//! conversation GUIDs, the mechanisms a context offers with their metadata,
//! and the system random source.

use alloc::sync::Arc;
use core::ops::Range;

use rskrb5_ng::{
    extensions::{Extension, Registry},
    gss::{
        Name, NameType,
        negoex::{
            AuthScheme, Context, ConversationId, Mechanism, MechanismStep, ProviderFailure, Request,
        },
    },
};

use super::{
    context::{Context as _, TestError},
    negoextest::{Knobs, OID_FIRST, OID_SECOND, Registered, TestMechanism},
};

/// The scheme GUID of the first test mechanism.
const GUID_FIRST: &str = "c0a28569-66ac-0000-0000-000000000000";

/// The scheme GUID of the second test mechanism.
const GUID_SECOND: &str = "d1b08469-2ca8-0000-0000-000000000000";

/// An initiator offering both test mechanisms, with the system random
/// source.
fn initiator() -> Result<Context, TestError> {
    let mut registry = Registry::new();
    for oid in [OID_FIRST, OID_SECOND] {
        registry.register(Extension::GssMechanism(Arc::new(Registered {
            id: format!("negoextest-{}", oid.last().copied().unwrap_or(0)),
            oid: oid.to_vec(),
        })))?;
    }
    let mechanisms: Vec<Arc<dyn Mechanism>> = vec![
        TestMechanism::shared(&OID_FIRST, Knobs::default()),
        TestMechanism::shared(&OID_SECOND, Knobs::default()),
    ];
    Ok(Context::initiator(&registry, &mechanisms, Request::new())?)
}

/// A provider failure reports the reason it was made with.
#[test]
fn provider_failures_keep_their_reason() {
    assert_eq!(
        ProviderFailure::new("the token was refused").reason(),
        "the token was refused"
    );
    assert_eq!(
        ProviderFailure::new("the token was refused").to_string(),
        "the token was refused"
    );
}

/// A request names the target it was given.
#[test]
fn requests_name_their_target() -> Result<(), TestError> {
    assert!(Request::new().target().is_none());
    let target = Name::import(b"HTTP@www.example.com", NameType::HostbasedService)?;
    let request = Request::new().with_target(target.clone());
    assert_eq!(request.target(), Some(&target));
    Ok(())
}

/// A mechanism step gives back its output, and `Debug` shows only its
/// length.
#[test]
fn mechanism_steps_give_back_their_output() {
    assert_eq!(
        MechanismStep::complete(Some(vec![7, 8, 9])).output(),
        Some(&[7, 8, 9][..])
    );
    assert_eq!(MechanismStep::continue_needed(None).output(), None);
    assert_eq!(
        MechanismStep::continue_needed(Some(Vec::new())).output(),
        Some(&[][..])
    );
    assert!(
        format!("{:?}", MechanismStep::complete(Some(vec![7, 8, 9]))).starts_with("MechanismStep")
    );
    assert!(
        format!("{:?}", MechanismStep::complete(Some(vec![7, 8, 9])))
            .contains("output_len: Some(3)")
    );
}

/// Scheme and conversation GUIDs display in the mixed-endian GUID form, and
/// `Debug` wraps that form in the type's name.
#[test]
fn guids_display_in_guid_form() {
    let bytes = [
        0x69, 0x85, 0xa2, 0xc0, 0xac, 0x66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(AuthScheme::from_bytes(bytes).to_string(), GUID_FIRST);
    assert_eq!(
        format!("{:?}", AuthScheme::from_bytes(bytes)),
        format!("AuthScheme({GUID_FIRST})")
    );
    assert_eq!(ConversationId::from_bytes(bytes).to_string(), GUID_FIRST);
    assert_eq!(
        format!("{:?}", ConversationId::from_bytes(bytes)),
        format!("ConversationId({GUID_FIRST})")
    );
}

/// After its first step an initiator lists both mechanisms in order, each
/// with the metadata its provider returned.
#[test]
fn contexts_list_their_mechanisms_with_metadata() -> Result<(), TestError> {
    let mut context = initiator()?;
    let first = context.step(None)?;
    assert!(first.token().is_some());
    let mechanisms = context.mechanisms();
    let schemes: Vec<String> = mechanisms
        .iter()
        .map(|mechanism| mechanism.scheme().to_string())
        .collect();
    assert_eq!(schemes, [GUID_FIRST, GUID_SECOND]);
    for mechanism in &mechanisms {
        assert_eq!(mechanism.metadata(), b"X");
        let shown = format!("{mechanism:?}");
        assert!(shown.starts_with("MechanismMetadata"), "{shown}");
        assert!(shown.contains("metadata_len: 1"), "{shown}");
    }
    Ok(())
}

/// The system random source fills the conversation id and the NEGO random:
/// two initiators send different, non-zero values.
#[test]
fn the_system_random_source_fills_ids_and_nonces() -> Result<(), TestError> {
    let mut tokens = Vec::new();
    for _ in 0_u8..2 {
        let token = initiator()?
            .step(None)?
            .into_token()
            .context("a first token")?;
        tokens.push(token);
    }
    let field = |token: &[u8], range: Range<usize>| -> Result<Vec<u8>, TestError> {
        Ok(token.get(range).context("a NEGO header")?.to_vec())
    };
    for range in [24..40, 40..72] {
        let one = field(tokens.first().context("one")?, range.clone())?;
        let two = field(tokens.get(1).context("two")?, range)?;
        assert!(one.iter().any(|byte| *byte != 0));
        assert_ne!(one, two);
    }
    Ok(())
}
