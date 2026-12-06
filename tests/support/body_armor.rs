//! An armor that changes only the request body a real FAST armor changes.
//!
//! `preauth::fast` sets the `canonicalize` KDC option (bit 15) in the body it sends (RFC 6806
//! section 11) after the engine handed the body to a preauthentication mechanism. This double does
//! the same to the request and leaves everything else, the reply included, alone, so a fake KDC
//! that is not armored can check what a mechanism bound its answer to against the body it received.

use rasn::der;
use rskrb5_ng::{
    client::stepwise::{ArmorRequest, ArmoredExchange, ArmoredReply},
    extensions::ProviderError,
    keytab::EncryptionKey,
};
use zeroize::Zeroizing;

/// RFC 4120 `KDCOptions` bit 15, `canonicalize`.
const CANONICALIZE_BIT: usize = 15;

/// The armor double.
pub(crate) struct BodyArmor(EncryptionKey);

impl BodyArmor {
    /// An armor with a fixed key.
    pub(crate) fn new() -> Self {
        Self(EncryptionKey::new(18, vec![0x42; 32]))
    }
}

impl ArmoredExchange for BodyArmor {
    fn armor_request(
        &mut self,
        request: &ArmorRequest<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let mut message: rasn_kerberos::AsReq =
            der::decode(request.request).map_err(|error| ProviderError::from(error.to_string()))?;
        if request.canonicalize
            && let Some(mut bit) = message.0.req_body.kdc_options.0.get_mut(CANONICALIZE_BIT)
        {
            *bit = true;
        }
        der::encode(&message)
            .map(Zeroizing::new)
            .map_err(|error| ProviderError::from(error.to_string()))
    }

    fn unwrap_reply(&mut self, reply: &[u8]) -> Result<ArmoredReply, ProviderError> {
        Ok(ArmoredReply::new(
            Zeroizing::new(reply.to_vec()),
            None,
            None,
        ))
    }

    fn armor_key(&self) -> Option<&EncryptionKey> {
        Some(&self.0)
    }
}
