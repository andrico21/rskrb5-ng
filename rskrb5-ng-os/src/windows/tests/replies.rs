//! The parsing of the LSA's reply buffers at their bounds (`NTSecAPI.h`
//! layouts for the target's pointer width).

use rskrb5_ng::ccache::{Credential, CredentialTimes, EncryptionKey, Principal};

use crate::{
    error::Platform,
    lsa_wire::{
        CacheInfo, POINTER, USTRING, align,
        parse::{View, cache_entries, credential},
    },
};

/// The address the synthetic replies claim.
const BASE: u64 = 0x7f00_0000;
/// `KERB_TICKET_CACHE_INFO_EX2`: four strings, three times, four 32-bit fields.
const INFO: usize = 4 * USTRING + 24 + 16;
/// The most entries or name components a reply may list.
const MAX_ITEMS: usize = 1024;
/// `KERB_EXTERNAL_TICKET`: the session key.
const KEY_AT: usize = 3 * POINTER + 3 * USTRING;
/// `KERB_EXTERNAL_TICKET`: the ticket flags.
const FLAGS_AT: usize = KEY_AT + align(8 + POINTER, POINTER);
/// `KERB_EXTERNAL_TICKET`: the encoded ticket size, after the five times.
const SIZE_AT: usize = align(FLAGS_AT + 8, 8) + 40;
/// `KERB_EXTERNAL_TICKET`: the encoded ticket pointer.
const TICKET_AT: usize = align(SIZE_AT + 4, POINTER);

/// A `UNICODE_STRING` to write: text, or a null buffer with a length.
#[derive(Clone, Copy)]
enum Text<'text> {
    /// UTF-16 of the text.
    Of(&'text str),
    /// A null buffer whose length field says this many bytes.
    Null(u16),
}

/// A reply buffer under construction.
struct Reply(Vec<u8>);

impl Reply {
    /// Write `bytes` at `at`, growing the buffer.
    fn put(&mut self, at: usize, bytes: &[u8]) {
        let end = at.saturating_add(bytes.len());
        if self.0.len() < end {
            self.0.resize(end, 0);
        }
        if let Some(target) = self.0.get_mut(at..end) {
            target.copy_from_slice(bytes);
        }
    }

    /// Write a pointer to `offset` at `at`.
    fn pointer(&mut self, at: usize, offset: usize) {
        let address = BASE.saturating_add(u64::try_from(offset).unwrap_or_default());
        self.put(at, address.to_le_bytes().get(..POINTER).unwrap_or_default());
    }

    /// Append `bytes` and return their offset.
    fn data(&mut self, bytes: &[u8]) -> usize {
        let at = self.0.len();
        self.0.extend_from_slice(bytes);
        at
    }

    /// Write the `UNICODE_STRING` `text` at `at`.
    fn string(&mut self, at: usize, text: Text<'_>) {
        let (length, data) = match text {
            Text::Of(value) => {
                let units: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
                (u16::try_from(units.len()).unwrap_or_default(), Some(units))
            }
            Text::Null(length) => (length, None),
        };
        self.put(at, &length.to_le_bytes());
        self.put(at.saturating_add(2), &length.to_le_bytes());
        if let Some(units) = data {
            let offset = self.data(&units);
            self.pointer(at.saturating_add(align(4, POINTER)), offset);
        }
    }

    /// Append a `KERB_EXTERNAL_NAME` of `count` components `component`.
    fn name(&mut self, name_type: i16, component: &str, count: u16) -> usize {
        let at = self.0.len();
        let first = at.saturating_add(align(4, POINTER));
        self.put(at, &name_type.to_le_bytes());
        self.put(at.saturating_add(2), &count.to_le_bytes());
        let slots = usize::from(count);
        self.put(first, &vec![0; slots.saturating_mul(USTRING)]);
        for index in 0..slots {
            self.string(
                first.saturating_add(index.saturating_mul(USTRING)),
                Text::Of(component),
            );
        }
        at
    }
}

/// A `KERB_QUERY_TKT_CACHE_EX2_RESPONSE` listing `entries`.
fn query(count: u32, entries: &[[&str; 4]], key_type: u32) -> Reply {
    let first = align(8, POINTER);
    let mut reply = Reply(vec![
        0;
        first.saturating_add(entries.len().saturating_mul(INFO))
    ]);
    reply.put(0, &20_u32.to_le_bytes());
    reply.put(4, &count.to_le_bytes());
    for (index, texts) in entries.iter().enumerate() {
        let at = first.saturating_add(index.saturating_mul(INFO));
        for (slot, text) in texts.iter().enumerate() {
            reply.string(
                at.saturating_add(slot.saturating_mul(USTRING)),
                Text::Of(text),
            );
        }
        reply.put(at.saturating_add(4 * USTRING + 32), &key_type.to_le_bytes());
    }
    reply
}

/// A `KERB_EXTERNAL_TICKET` for `HTTP/web` whose client has `count`
/// components `c` and whose service realm (`DomainName`) is `domain`.
fn external(count: u16, domain: Text<'_>) -> Reply {
    let mut reply = Reply(vec![0; TICKET_AT + POINTER]);
    let service = reply.name(2, "web", 1);
    reply.pointer(0, service);
    let client = reply.name(1, "c", count);
    reply.pointer(2 * POINTER, client);
    reply.string(3 * POINTER, domain);
    reply.put(KEY_AT, &18_i32.to_le_bytes());
    reply.put(KEY_AT + 4, &32_u32.to_le_bytes());
    let key = reply.data(&[5; 32]);
    reply.pointer(KEY_AT + 8, key);
    reply.put(SIZE_AT, &3_u32.to_le_bytes());
    let ticket = reply.data(&[0x61, 1, 0]);
    reply.pointer(TICKET_AT, ticket);
    reply
}

/// The failure of a malformed reply.
const fn malformed(reason: &'static str) -> Platform {
    Platform::MalformedReply {
        cache_type: "MSLSA",
        reason,
    }
}

/// The entry the LSA lists for a ticket of `client@realm` for `server@realm`.
fn entry(client: &str, server: &[&str], realm: &str, key_type: i32) -> CacheInfo {
    CacheInfo::of(&Credential::new(
        Principal::new(realm, 1, vec![client.to_owned()]),
        Principal::new(
            realm,
            2,
            server.iter().map(|part| (*part).to_owned()).collect(),
        ),
        EncryptionKey::new(key_type, Vec::new()),
        CredentialTimes::default(),
        [0; 4],
        Vec::new().into(),
    ))
}

/// Entries sit at the SDK's stride, and the count is bounded at 1024.
#[test]
fn query_entries_follow_the_sdk_layout() -> Result<(), Platform> {
    // Given a response with two entries, one with 1024, and one with 1025
    // that are all present.
    let two = query(
        2,
        &[
            ["alice", "R", "krbtgt/R", "R"],
            ["bob", "S", "HTTP/web", "S"],
        ],
        18,
    );
    let same = ["c", "R", "s", "R"];
    let full = query(1024, &vec![same; MAX_ITEMS], 17);
    let over = query(1025, &vec![same; MAX_ITEMS + 1], 17);
    // When they are parsed.
    let parsed = cache_entries(View::new(&two.0, BASE))?;
    let at_bound = cache_entries(View::new(&full.0, BASE))?;
    // Then each entry is read at its own offset, the bound is accepted and
    // one more is refused.
    assert_eq!(
        parsed,
        [
            entry("alice", &["krbtgt", "R"], "R", 18),
            entry("bob", &["HTTP", "web"], "S", 18)
        ]
    );
    assert_eq!(at_bound.len(), MAX_ITEMS);
    assert_eq!(
        cache_entries(View::new(&over.0, BASE)),
        Err(malformed("ticket count"))
    );
    Ok(())
}

/// A null string buffer is the empty string only when its length is zero;
/// a name has between 1 and 1024 components.
#[test]
fn null_strings_and_name_component_counts() -> Result<(), Platform> {
    // Given tickets with an empty null realm, a null realm with a length, and
    // clients of 0, 1024 and 1025 components.
    let empty = external(1, Text::Null(0));
    let dangling = external(1, Text::Null(2));
    let none = external(0, Text::Of("R"));
    let most = external(1024, Text::Of("R"));
    let too_many = external(1025, Text::Of("R"));
    // When they are converted.
    let realmless = credential(View::new(&empty.0, BASE), "R")?.ok_or(malformed("no ticket"))?;
    let long = credential(View::new(&most.0, BASE), "R")?.ok_or(malformed("no ticket"))?;
    // Then the empty realm is kept, the dangling one and the bad counts are
    // refused, and 1024 components are read.
    assert_eq!(realmless.server().realm, "");
    assert_eq!(
        credential(View::new(&dangling.0, BASE), "R"),
        Err(malformed("null pointer with a length"))
    );
    let count = Err(malformed("name component count"));
    assert_eq!(credential(View::new(&none.0, BASE), "R"), count);
    assert_eq!(credential(View::new(&too_many.0, BASE), "R"), count);
    assert_eq!(long.client().components.len(), MAX_ITEMS);
    Ok(())
}
