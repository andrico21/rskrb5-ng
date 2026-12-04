/// The one mapping of a [`Ticket`] error into the message errors that carry the same cases: a
/// key mismatch becomes `TicketKeyEtypeMismatch`.
#[cfg(feature = "messages")]
macro_rules! ticket_into {
    ($($domain:ident),+ $(,)?) => {
        $(impl From<Ticket> for $domain {
            #[inline]
            fn from(error: Ticket) -> Self {
                match error {
                    Ticket::Decode { target, message } => Self::Decode { target, message },
                    Ticket::Encode { target, message } => Self::Encode { target, message },
                    Ticket::InvalidMessage {
                        field,
                        expected,
                        actual,
                    } => Self::InvalidMessage {
                        field,
                        expected,
                        actual,
                    },
                    Ticket::UnsupportedEtype(etype) => Self::UnsupportedEtype(etype),
                    Ticket::KeyEtypeMismatch {
                        key_etype,
                        encrypted_data_etype,
                    } => Self::TicketKeyEtypeMismatch {
                        key_etype,
                        encrypted_data_etype,
                    },
                    Ticket::Random(source) => Self::Random(source),
                    Ticket::Crypto(source) => Self::Crypto(source),
                }
            }
        })+
    };
}

#[cfg(feature = "messages")]
ticket_into!(Client, KdcRep, KdcReq, KrbCred, Service);
