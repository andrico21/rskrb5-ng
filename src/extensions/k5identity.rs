//! The `.k5identity` grammar (MIT 1.22.2 `ccselect_k5identity.c`) and the
//! `fnmatch` subset its patterns use.

use super::checks;
use crate::ccache::Principal;

/// The longest line text, before trailing blanks, that can match.
///
/// MIT reads lines with `fgets` into a 256-byte buffer
/// (`ccselect_k5identity.c:158,177`), so such a line is read whole. MIT parses
/// each 255-byte piece of a longer line as a line of its own, so the first
/// piece is parsed without the text after it, which drops the constraints
/// there, and a later piece can match as a line of its own; here such a line
/// never matches and the next line is read.
const MAX_LINE_BYTES: usize = 255;
/// MIT `KRB5_NT_PRINCIPAL`, the name type `krb5_parse_name` assigns.
const NT_PRINCIPAL: i32 = 1;
/// MIT `KRB5_NT_SRV_HST`.
const NT_SRV_HST: i32 = 3;
/// The separators MIT's line parser skips (`ccselect_k5identity.c:96`).
const BLANKS: [u8; 4] = *b" \t\r\n";

/// The client principal of the first line whose constraints `server`
/// satisfies (MIT `k5identity_choose`, `ccselect_k5identity.c:176-183`).
///
/// A line that holds a NUL byte never matches. MIT's reader ends the line,
/// and so a pattern, at the first NUL (`fgets` keeps it and `parse_line`
/// reads a C string, `ccselect_k5identity.c:96-125,177`).
pub(super) fn choose(
    bytes: &[u8],
    server: &Principal,
    default_realm: Option<&str>,
) -> Option<Principal> {
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| {
            let text = line.iter().rposition(|byte| !BLANKS.contains(byte));
            text.is_none_or(|last| last < MAX_LINE_BYTES) && !line.contains(&0)
        })
        .find_map(|line| parse_line(line, server, default_realm))
}

/// One line: a principal, then `name=pattern` constraints; any unknown or
/// malformed constraint fails the line (`ccselect_k5identity.c:85-127`).
fn parse_line(line: &[u8], server: &Principal, default_realm: Option<&str>) -> Option<Principal> {
    let mut fields = line
        .split(|byte| BLANKS.contains(byte))
        .filter(|field| !field.is_empty());
    let principal = fields.next().filter(|field| field.first() != Some(&b'#'))?;
    for field in fields {
        let separator = field.iter().position(|byte| *byte == b'=')?;
        let name = field.get(..separator)?;
        let pattern = field.get(separator.saturating_add(1)..)?;
        if !constraint(name, pattern, server) {
            return None;
        }
    }
    parse_principal(principal, default_realm)
}

/// MIT `check_constraint` (`ccselect_k5identity.c:68-82`).
fn constraint(name: &[u8], pattern: &[u8], server: &Principal) -> bool {
    let host_based = server.name_type == NT_SRV_HST && server.components.len() >= 2;
    match name {
        b"realm" => text_matches(pattern, server.realm.as_bytes()),
        b"service" => {
            host_based
                && server
                    .components
                    .first()
                    .is_some_and(|service| text_matches(pattern, service.as_bytes()))
        }
        b"host" => {
            host_based
                && server
                    .components
                    .get(1)
                    .is_some_and(|host| text_matches(pattern, host.to_ascii_lowercase().as_bytes()))
        }
        _ => false,
    }
}

/// Whether a server text matches `pattern`; a text with a NUL byte matches
/// none. MIT matches a copy of it as a C string (`k5memdup0`,
/// `ccselect_k5identity.c:53,64`), which ends at the NUL.
fn text_matches(pattern: &[u8], text: &[u8]) -> bool {
    !text.contains(&0) && fnmatch(pattern, text)
}

/// `krb5_parse_name` for the principal field (MIT `parse.c:43-118,128-170`).
///
/// `/` separates components, the first unescaped `@` starts the realm, and
/// `\n`, `\t`, `\b`, `\0` and `\<char>` are escapes. A missing realm takes the
/// default realm; without one the line does not match. A principal with an
/// empty realm or component, a control character, a realm or component over
/// `MAX_NAME_BYTES` bytes or more than `MAX_NAMES` components never matches,
/// nor does one whose realm or a component is not UTF-8, which MIT accepts
/// (`krb5_parse_name` copies bytes, `ccselect_k5identity.c:124-125`).
fn parse_principal(field: &[u8], default_realm: Option<&str>) -> Option<Principal> {
    let mut components: Vec<Vec<u8>> = vec![Vec::new()];
    let mut realm: Option<Vec<u8>> = None;
    let mut bytes = field.iter();
    while let Some(byte) = bytes.next() {
        let current = match realm.as_mut() {
            Some(text) => {
                if matches!(byte, b'/' | b'@') {
                    return None;
                }
                text
            }
            None if *byte == b'/' => {
                components.push(Vec::new());
                continue;
            }
            None if *byte == b'@' => {
                realm = Some(Vec::new());
                continue;
            }
            None => components.last_mut()?,
        };
        let value = if *byte == b'\\' {
            match bytes.next()? {
                b'n' => b'\n',
                b't' => b'\t',
                b'b' => 0x08,
                b'0' => 0x00,
                other => *other,
            }
        } else {
            *byte
        };
        current.push(value);
    }
    let realm_text = match realm {
        Some(text) => String::from_utf8(text).ok()?,
        None => default_realm?.to_owned(),
    };
    let names = components
        .into_iter()
        .map(String::from_utf8)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let principal = Principal::new(realm_text, NT_PRINCIPAL, names);
    checks::principal(&principal).then_some(principal)
}

/// POSIX `fnmatch(pattern, text, 0)` as glibc's `posix/fnmatch_loop.c`
/// implements it in the C locale, the call MIT makes
/// (`ccselect_k5identity.c:64`).
///
/// `*`, `?`, `\` quoting and bracket expressions ([`bracket`]); `^` negates
/// as `!` does, as in glibc without `POSIXLY_CORRECT`. `*` and `?` match `/`
/// and a leading `.`, as with flags 0. A NUL byte is an ordinary byte here,
/// where glibc ends its C string at it; neither a pattern ([`choose`]) nor a
/// server text ([`text_matches`]) with one reaches this function. One
/// backtracking point keeps the steps at `pattern.len() * text.len()`, and a
/// bracket is read in time linear in the pattern.
pub(super) fn fnmatch(pattern: &[u8], text: &[u8]) -> bool {
    let mut position = 0_usize;
    let mut cursor = 0_usize;
    let mut restart: Option<(usize, usize)> = None;
    loop {
        match step(pattern, position, text, cursor) {
            Step::Star(next) => {
                restart = Some((next, cursor));
                position = next;
            }
            Step::Matched(next_pattern) => {
                position = next_pattern;
                cursor = cursor.saturating_add(1);
            }
            Step::End => return true,
            Step::Mismatch => {
                let Some((star, from)) = restart else {
                    return false;
                };
                if from >= text.len() {
                    return false;
                }
                let advanced = from.saturating_add(1);
                restart = Some((star, advanced));
                position = star;
                cursor = advanced;
            }
        }
    }
}

/// A character-class predicate.
type Class = fn(u8) -> bool;

/// One matcher step.
enum Step {
    /// A `*` whose remaining pattern starts at the index.
    Star(usize),
    /// One text byte matched; the pattern continues at the index.
    Matched(usize),
    /// Pattern and text both ended.
    End,
    /// No match at this alignment.
    Mismatch,
}

/// Match the pattern item at `position` against the text byte at `cursor`.
fn step(pattern: &[u8], position: usize, text: &[u8], cursor: usize) -> Step {
    let Some(token) = pattern.get(position) else {
        return if cursor == text.len() {
            Step::End
        } else {
            Step::Mismatch
        };
    };
    if *token == b'*' {
        return Step::Star(position.saturating_add(1));
    }
    let Some(byte) = text.get(cursor) else {
        return Step::Mismatch;
    };
    let after = position.saturating_add(1);
    let outcome = match token {
        b'?' => Some(after),
        b'\\' => pattern
            .get(after)
            .and_then(|quoted| (quoted == byte).then_some(after.saturating_add(1))),
        b'[' => match bracket(pattern, after, *byte) {
            Bracket::Matched(next) => Some(next),
            Bracket::Refused => None,
            Bracket::Literal => (*byte == b'[').then_some(after),
        },
        literal => (literal == byte).then_some(after),
    };
    outcome.map_or(Step::Mismatch, Step::Matched)
}

/// The outcome of a bracket expression against one text byte.
enum Bracket {
    /// The byte matched; the pattern continues at the index after `]`.
    Matched(usize),
    /// No match at this alignment, also for a malformed expression that glibc
    /// refuses with `FNM_NOMATCH`.
    Refused,
    /// The bracket is unterminated: `[` is a literal byte.
    Literal,
}

/// One item of a bracket expression.
enum Item {
    /// A class or an equivalence class the byte is in, and the index after it.
    In(usize),
    /// A class or an equivalence class the byte is not in, and the index after
    /// it.
    Out(usize),
    /// A byte, possibly quoted, that may start a range.
    Byte(u8),
    /// A single-byte collating symbol `[.c.]`, which starts a range before
    /// `-` even when `]` follows.
    Symbol(u8),
}

/// Evaluate the bracket expression that starts at `start` (after `[`) against
/// `byte`, as glibc's `fnmatch_loop.c` does in the C locale.
///
/// It knows the twelve classes of `wctype`, a single-byte collating symbol
/// `[.c.]` and an equivalence class `[=c=]` (in the C locale each byte is its
/// own collating element and class), and gives glibc's answer for a malformed
/// expression: before an earlier item matched, an unknown class name, an
/// empty, multi-byte or unterminated collating symbol and a range with no end
/// refuse the alignment, and an equivalence class that is not one byte closed
/// by `=]` is a `[` byte; after a match [`matched`] skips the rest by glibc's
/// own rules; an unterminated bracket matches a literal `[`.
fn bracket(pattern: &[u8], start: usize, byte: u8) -> Bracket {
    let get = |index: usize| pattern.get(index).copied();
    let negated = matches!(get(start), Some(b'!' | b'^'));
    let mut index = start.saturating_add(usize::from(negated));
    let mut current = get(index);
    index = index.saturating_add(1);
    loop {
        let Some(first) = current else {
            return Bracket::Literal;
        };
        let item = match first {
            b'\\' => {
                let Some(quoted) = get(index) else {
                    return Bracket::Refused;
                };
                index = index.saturating_add(1);
                Item::Byte(quoted)
            }
            b'[' if get(index) == Some(b':') => match class(pattern, index) {
                Named::Class(predicate, next) if predicate(byte) => Item::In(next),
                Named::Class(_, next) => Item::Out(next),
                Named::Unknown => return Bracket::Refused,
                Named::Text => Item::Byte(b'['),
            },
            b'[' if get(index) == Some(b'=') => match equivalence(pattern, index) {
                Some((element, next)) if element == byte => Item::In(next),
                Some((_, next)) => Item::Out(next),
                None => Item::Byte(b'['),
            },
            b'[' if get(index) == Some(b'.') => match collating(pattern, index) {
                Some((Some(element), next)) => {
                    index = next;
                    Item::Symbol(element)
                }
                _ => return Bracket::Refused,
            },
            other => Item::Byte(other),
        };
        let (low, range) = match item {
            Item::In(next) => return matched(pattern, next, negated),
            Item::Out(next) => {
                current = get(next);
                index = next.saturating_add(1);
                if current == Some(b']') {
                    break;
                }
                continue;
            }
            Item::Byte(low) => (
                low,
                get(index) == Some(b'-')
                    && get(index.saturating_add(1)).is_some_and(|end| end != b']'),
            ),
            Item::Symbol(low) => (
                low,
                get(index) == Some(b'-') && get(index.saturating_add(1)).is_some(),
            ),
        };
        if !range && low == byte {
            return matched(pattern, index, negated);
        }
        current = get(index);
        index = index.saturating_add(1);
        if current == Some(b'-') && get(index) != Some(b']') {
            let Some((high, next)) = range_end(pattern, index) else {
                return Bracket::Refused;
            };
            index = next;
            if (low..=high).contains(&byte) {
                return matched(pattern, index, negated);
            }
            current = get(index);
            index = index.saturating_add(1);
        }
        if current == Some(b']') {
            break;
        }
    }
    if negated {
        Bracket::Matched(index)
    } else {
        Bracket::Refused
    }
}

/// The end of a range at `index` (after `-`): a byte, a quoted byte or a
/// single-byte collating symbol, and the index after it; `None` when the
/// pattern ends or the symbol is not one byte, which glibc refuses.
fn range_end(pattern: &[u8], index: usize) -> Option<(u8, usize)> {
    let after = index.saturating_add(1);
    match pattern.get(index)? {
        b'[' if pattern.get(after) == Some(&b'.') => match collating(pattern, after)? {
            (Some(element), next) => Some((element, next)),
            (None, _) => None,
        },
        b'\\' => Some((*pattern.get(after)?, after.saturating_add(1))),
        end => Some((*end, after)),
    }
}

/// Skip the rest of a bracket expression whose item before `index` matched.
///
/// This is glibc's `matched:` loop, whose rules for the items it skips are
/// looser than the evaluation's: it does not check a class name.
fn matched(pattern: &[u8], mut index: usize, negated: bool) -> Bracket {
    let get = |at: usize| pattern.get(at).copied();
    loop {
        let current = get(index);
        index = index.saturating_add(1);
        match current {
            Some(b']') => break,
            None => return Bracket::Literal,
            Some(b'\\') => {
                if get(index).is_none() {
                    return Bracket::Refused;
                }
                index = index.saturating_add(1);
            }
            Some(b'[') if get(index) == Some(b':') => {
                let mut end = index;
                loop {
                    end = end.saturating_add(1);
                    if get(end) == Some(b':') && get(end.saturating_add(1)) == Some(b']') {
                        index = end.saturating_add(2);
                        break;
                    }
                    if !get(end).is_some_and(|name| (b'a'..=b'y').contains(&name)) {
                        break;
                    }
                }
            }
            Some(b'[') if get(index) == Some(b'=') => {
                let terminated = get(index.saturating_add(1)).is_some()
                    && get(index.saturating_add(2)) == Some(b'=')
                    && get(index.saturating_add(3)) == Some(b']');
                if !terminated {
                    return Bracket::Refused;
                }
                index = index.saturating_add(4);
            }
            Some(b'[') if get(index) == Some(b'.') => match collating(pattern, index) {
                Some((_, next)) => index = next,
                None => return Bracket::Refused,
            },
            Some(_) => {}
        }
    }
    if negated {
        Bracket::Refused
    } else {
        Bracket::Matched(index)
    }
}

/// A collating symbol whose `.` opener is at `start`: its byte when it holds
/// exactly one (the C locale has no longer collating element) and the index
/// after `.]`, or `None` when it is unterminated.
fn collating(pattern: &[u8], start: usize) -> Option<(Option<u8>, usize)> {
    let body = start.saturating_add(1);
    let rest = pattern.get(body..)?;
    let end = rest.windows(2).position(|pair| pair == b".]")?;
    let element = match rest.get(..end)? {
        [single] => Some(*single),
        _ => None,
    };
    Some((element, body.saturating_add(end).saturating_add(2)))
}

/// An equivalence class `[=c=]` whose `=` opener is at `start`: its byte and
/// the index after `=]`, or `None` when it is not one byte closed by `=]`
/// (then glibc reads its `[` as a byte).
fn equivalence(pattern: &[u8], start: usize) -> Option<(u8, usize)> {
    match pattern.get(start.saturating_add(1)..start.saturating_add(4))? {
        [element, b'=', b']'] => Some((*element, start.saturating_add(4))),
        _ => None,
    }
}

/// What follows `[:` in a bracket expression.
enum Named {
    /// Not a class name (a byte outside `a`..`y` before `:]`, as glibc tests
    /// it): glibc reads the `[` as a byte.
    Text,
    /// A name `wctype` does not know in the C locale.
    Unknown,
    /// A class: its predicate and the index after `:]`.
    Class(Class, usize),
}

/// The `[:name:]` class whose `:` opener is at `start`. glibc's bound on the
/// name length (`CHARCLASS_NAME_MAX`, 2048) exceeds any `.k5identity` line.
fn class(pattern: &[u8], start: usize) -> Named {
    let body = start.saturating_add(1);
    let rest = pattern.get(body..).unwrap_or_default();
    let Some(end) = rest.iter().position(|byte| !(b'a'..=b'y').contains(byte)) else {
        return Named::Text;
    };
    if rest.get(end..end.saturating_add(2)) != Some(&b":]"[..]) {
        return Named::Text;
    }
    let predicate: Class = match rest.get(..end).unwrap_or_default() {
        b"alnum" => |byte| byte.is_ascii_alphanumeric(),
        b"alpha" => |byte| byte.is_ascii_alphabetic(),
        b"blank" => |byte| matches!(byte, b' ' | b'\t'),
        b"cntrl" => |byte| byte.is_ascii_control(),
        b"digit" => |byte| byte.is_ascii_digit(),
        b"graph" => |byte| byte.is_ascii_graphic(),
        b"lower" => |byte| byte.is_ascii_lowercase(),
        b"print" => |byte| byte.is_ascii_graphic() || byte == b' ',
        b"punct" => |byte| byte.is_ascii_punctuation(),
        b"space" => |byte| matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'),
        b"upper" => |byte| byte.is_ascii_uppercase(),
        b"xdigit" => |byte| byte.is_ascii_hexdigit(),
        _ => return Named::Unknown,
    };
    Named::Class(predicate, body.saturating_add(end).saturating_add(2))
}
