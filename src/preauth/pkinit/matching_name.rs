//! The text of a certificate name as MIT 1.22.2 matches it.
//!
//! MIT prints it with OpenSSL's `X509_NAME_print_ex(name, 0, XN_FLAG_SEP_COMMA_PLUS)`
//! (`pkinit_crypto_openssl.c:4769-4784`).
//!
//! The RDNs appear in encoded order, joined by `,`; the attributes of one RDN
//! are joined by `+`; each attribute is `short-name=value` (the OpenSSL short
//! name, or the dotted OID when it has none). Nothing is escaped. A value is
//! the code points OpenSSL prints for it (`code_points`): the characters of a
//! `UTF8String`, the units of a `BMPString`, and for every other type one per
//! byte that OpenSSL prints (a `BIT STRING`'s unused-bits byte is not printed),
//! so a NUL that OpenSSL prints reaches the text whatever the type, and a 0x00
//! byte that it does not print (the unused-bits byte, the high byte of a
//! `BMPString` unit) is no NUL in the text. A code point below
//! U+0100 is the single character (OpenSSL writes the raw byte; here it is the
//! Latin-1 character, so a pattern sees one character per byte as in the C
//! locale), U+0100 to U+FFFF is `\UXXXX` and above is `\WXXXXXXXX`.
//!
//! OpenSSL's decoder takes a name value only of the universal class and of a
//! type that the `ASN1_PRINTABLE` mask admits through `tag2bit`
//! (`tasn_dec.c:65-92,239-255` and `tasn_typ.c:57` at OpenSSL 3.0.15): a
//! `NumericString`, a `PrintableString`, a `TeletexString`, an `IA5String`, a
//! `BIT STRING`, a `UniversalString`, a `BMPString`, a `UTF8String`, a
//! `SEQUENCE` or a universal tag it knows no type of (7, 8, 9, 11, 13, 14, 15
//! and 29). MIT cannot load a certificate whose name holds any other value.
//! This crate loads such a value whenever its DER parser accepts it, which is
//! every other universal type of tag number 30 or below but tag 0 and
//! `GraphicString` (a `BOOLEAN`, an `INTEGER`, an `OCTET STRING`, a `NULL`,
//! an `OBJECT IDENTIFIER`, an `ENUMERATED`, a `SET`, a `VideotexString`, a
//! `UTCTime`, a `GeneralizedTime`, a `VisibleString` and a `GeneralString`)
//! and every value of the application, context-specific or private class
//! whose tag number is below 2^32 (its DER parser refuses a larger one), and
//! renders it as `do_print_ex` prints it. A universal tag number above 30 is
//! refused by its DER parser, as OpenSSL refuses it (`ASN1_tag2bit`,
//! `tasn_dec.c:87-92`).

use core::fmt::Write as _;

use der::{Encode as _, Tag, Tagged as _, asn1::Any, oid::ObjectIdentifier};
use x509_cert::{attr::AttributeTypeAndValue, name::Name};

use crate::error::Pkinit as Error;

/// OpenSSL's short names of the attribute types it knows (`objects.txt`).
const SHORT_NAMES: [(&str, &str); 30] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.4", "SN"),
    ("2.5.4.5", "serialNumber"),
    ("2.5.4.6", "C"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.9", "street"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.12", "title"),
    ("2.5.4.13", "description"),
    ("2.5.4.15", "businessCategory"),
    ("2.5.4.17", "postalCode"),
    ("2.5.4.20", "telephoneNumber"),
    ("2.5.4.41", "name"),
    ("2.5.4.42", "GN"),
    ("2.5.4.43", "initials"),
    ("2.5.4.44", "generationQualifier"),
    ("2.5.4.45", "x500UniqueIdentifier"),
    ("2.5.4.46", "dnQualifier"),
    ("2.5.4.65", "pseudonym"),
    ("1.2.840.113549.1.9.1", "emailAddress"),
    ("1.2.840.113549.1.9.2", "unstructuredName"),
    ("1.2.840.113549.1.9.8", "unstructuredAddress"),
    ("0.9.2342.19200300.100.1.1", "UID"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("1.3.6.1.4.1.311.60.2.1.1", "jurisdictionL"),
    ("1.3.6.1.4.1.311.60.2.1.2", "jurisdictionST"),
    ("1.3.6.1.4.1.311.60.2.1.3", "jurisdictionC"),
    ("2.5.4.97", "organizationIdentifier"),
];

/// The malformed-name error.
const fn unprintable() -> Error {
    Error::Malformed {
        structure: "certificate name",
        reason: "a name value OpenSSL cannot print",
    }
}

/// Append the rendering of code point `code` to `out`.
///
/// # Errors
/// Returns [`Error::Malformed`] when formatting fails.
fn push_code_point(out: &mut String, code: u32) -> Result<(), Error> {
    let written = match (u8::try_from(code), u16::try_from(code)) {
        (Ok(byte), _) => {
            out.push(char::from(byte));
            Ok(())
        }
        (Err(_byte), Ok(unit)) => write!(out, "\\U{unit:04X}"),
        (Err(_byte), Err(_unit)) => write!(out, "\\W{code:08X}"),
    };
    written.map_err(|_detail| unprintable())
}

/// The code points OpenSSL prints for the attribute value `value` with MIT's
/// flags (`do_print_ex` with no string flag, `a_strex.c:332-411` at OpenSSL
/// 3.0.15).
///
/// A `UTF8String` is its characters and a `BMPString` its 2-byte units. Every
/// other value is a byte per code point: the content of a character string or
/// of a value of another type, the whole encoding of a `SEQUENCE` or `SET`
/// (which OpenSSL's decoder keeps encoded, `tasn_dec.c:757-782`), and the bits
/// of a `BIT STRING` after its unused-bits byte, the unused bits cleared
/// (`ossl_c2i_ASN1_BIT_STRING`, `a_bitstr.c:79-131`).
///
/// # Errors
/// Returns [`Error::Malformed`] for invalid UTF-8, an odd-length `BMPString`
/// or a `BIT STRING` with no unused-bits byte or more than 7 unused bits.
fn code_points(value: &Any) -> Result<Vec<u32>, Error> {
    let bytes = |raw: &[u8]| raw.iter().map(|byte| u32::from(*byte)).collect();
    let content = value.value();
    let tag = value.tag();
    if tag == Tag::Utf8String {
        let text = str::from_utf8(content).map_err(|_detail| unprintable())?;
        Ok(text.chars().map(u32::from).collect())
    } else if tag == Tag::BmpString {
        let (units, rest) = content.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(unprintable());
        }
        Ok(units
            .iter()
            .map(|unit| u32::from(u16::from_be_bytes(*unit)))
            .collect())
    } else if matches!(tag, Tag::Sequence | Tag::Set) {
        Ok(bytes(&value.to_der().map_err(|_detail| unprintable())?))
    } else if tag == Tag::BitString {
        let (unused, bits) = content.split_first().ok_or_else(unprintable)?;
        let kept = u8::MAX
            .checked_shl(u32::from(*unused))
            .ok_or_else(unprintable)?;
        let mut raw = bits.to_vec();
        if let Some(last) = raw.last_mut() {
            *last &= kept;
        }
        Ok(bytes(&raw))
    } else {
        Ok(bytes(content))
    }
}

/// Append the rendering of the attribute value `value`.
///
/// # Errors
/// Returns [`Error::Malformed`] for a value OpenSSL cannot print.
fn push_value(out: &mut String, value: &Any) -> Result<(), Error> {
    for code in code_points(value)? {
        push_code_point(out, code)?;
    }
    Ok(())
}

/// Append `short-name=value` for one attribute.
///
/// # Errors
/// Returns [`Error::Malformed`] for a value OpenSSL cannot print.
fn push_attribute(out: &mut String, attribute: &AttributeTypeAndValue) -> Result<(), Error> {
    let dotted = ObjectIdentifier::to_string(&attribute.oid);
    let name = SHORT_NAMES
        .iter()
        .find(|(oid, _)| *oid == dotted)
        .map_or(dotted.as_str(), |(_, short)| *short);
    out.push_str(name);
    out.push('=');
    push_value(out, &attribute.value)
}

/// The `XN_FLAG_SEP_COMMA_PLUS` rendering of `name`.
///
/// # Errors
/// Returns [`Error::Malformed`] for a value OpenSSL cannot print (invalid
/// UTF-8, an odd-length BMPString): MIT fails the whole selection then; and
/// for a `BIT STRING` that OpenSSL cannot decode (no unused-bits byte or more
/// than 7 unused bits).
pub(super) fn render(name: &Name) -> Result<String, Error> {
    let mut out = String::new();
    for (index, relative) in name.iter_rdn().enumerate() {
        if index > 0 {
            out.push(',');
        }
        for (position, attribute) in relative.iter().enumerate() {
            if position > 0 {
                out.push('+');
            }
            push_attribute(&mut out, attribute)?;
        }
    }
    Ok(out)
}
