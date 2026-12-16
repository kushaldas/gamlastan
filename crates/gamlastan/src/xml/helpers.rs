// gamlastan xml helper functions for XML element navigation and attribute access.
//
// These functions simplify namespace-aware element lookup and attribute extraction
// when deserializing SAML XML using the uppsala library.

use std::borrow::Cow;

use jiff::{SignedDuration, Timestamp};
use uppsala::{Document, NodeId};

use crate::xml::error::XmlError;

/// Find the first direct child element matching the given namespace URI and local name.
pub fn find_child_element<'a>(
    doc: &'a Document<'a>,
    parent: NodeId,
    namespace_uri: &str,
    local_name: &str,
) -> Option<NodeId> {
    doc.first_child_element_by_name_ns(parent, namespace_uri, local_name)
}

/// Find the direct child element matching the given namespace URI and local
/// name, for an element the schema allows at most once.
///
/// Errors if it occurs more than once. Reading only the first of several would
/// silently ignore the rest, so a later duplicate could carry a constraint
/// (a `RequestedAuthnContext`, a `Subject`) that is never seen.
pub fn find_unique_child_element<'a>(
    doc: &'a Document<'a>,
    parent: NodeId,
    namespace_uri: &str,
    local_name: &str,
) -> Result<Option<NodeId>, XmlError> {
    let target_ns_id = doc.resolve_namespace_id(namespace_uri);
    if doc.is_compact() && target_ns_id.is_none() {
        return Ok(None);
    }
    let mut first = None;
    let mut count = 0usize;
    for child in doc.children_iter(parent) {
        let matched = if let Some(ns_id) = target_ns_id {
            doc.element_ns_id_and_local(child)
                .is_some_and(|(id, _, local)| id == ns_id && local == local_name)
        } else {
            doc.element_qname_parts(child)
                .is_some_and(|(ns, _, local)| ns == Some(namespace_uri) && local == local_name)
        };
        if matched {
            count += 1;
            if first.is_none() {
                first = Some(child);
            }
        }
    }
    if count > 1 {
        return Err(XmlError::UnexpectedElement(format!(
            "{local_name} must occur at most once, found {count}"
        )));
    }
    Ok(first)
}

/// Find all direct child elements matching the given namespace URI and local name.
pub fn find_child_elements<'a>(
    doc: &'a Document<'a>,
    parent: NodeId,
    namespace_uri: &str,
    local_name: &str,
) -> Vec<NodeId> {
    doc.child_elements_by_name_ns(parent, namespace_uri, local_name)
}

/// Get a required attribute from an element by local name.
#[inline]
pub fn required_attribute<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    attr_name: &str,
) -> Result<&'a str, XmlError> {
    if let Some(value) = doc.get_attribute(node, attr_name) {
        return Ok(value);
    }
    let (_, _, local) = doc
        .element_qname_parts(node)
        .ok_or(XmlError::NotAnElement)?;
    Err(XmlError::MissingAttribute {
        element: local.to_string(),
        attribute: attr_name.to_string(),
    })
}

/// Get an optional attribute from an element by local name.
pub fn optional_attribute<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    attr_name: &str,
) -> Option<&'a str> {
    doc.get_attribute(node, attr_name)
}

/// Parse a required datetime attribute value.
pub fn parse_datetime_attr(
    doc: &Document<'_>,
    node: NodeId,
    attr_name: &str,
) -> Result<Timestamp, XmlError> {
    let value = required_attribute(doc, node, attr_name)?;
    parse_datetime(value)
}

/// Parse an optional datetime attribute value.
pub fn parse_optional_datetime_attr(
    doc: &Document<'_>,
    node: NodeId,
    attr_name: &str,
) -> Result<Option<Timestamp>, XmlError> {
    match optional_attribute(doc, node, attr_name) {
        Some(value) => Ok(Some(parse_datetime(value)?)),
        None => Ok(None),
    }
}

/// Fast-path parser for the standard 20-byte UTC SAML wire format
/// `YYYY-MM-DDTHH:MM:SSZ`.
///
/// Why this exists: SAML metadata aggregates (e.g. eduGAIN) and responses
/// carry tens of thousands of `validUntil` / `IssueInstant` timestamps, almost
/// all in exact 20-byte UTC form. Decoding the fixed ASCII offsets directly
/// avoids `jiff`'s generic RFC 3339 / `strtime` format-string dispatch while
/// still validating calendar dates via `jiff::civil::DateTime::new`. Returns
/// `None` for any other valid or invalid shape so callers fall back cleanly to
/// `jiff`'s full parser.
#[inline]
pub(crate) fn parse_utc_datetime_fast(s: &str) -> Option<Timestamp> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    #[inline(always)]
    fn d2(hi: u8, lo: u8) -> Option<i8> {
        let a = hi.wrapping_sub(b'0');
        let b = lo.wrapping_sub(b'0');
        if a < 10 && b < 10 {
            Some((a * 10 + b) as i8)
        } else {
            None
        }
    }
    let y_hi = d2(b[0], b[1])? as i16;
    let y_lo = d2(b[2], b[3])? as i16;
    let year = y_hi * 100 + y_lo;
    let month = d2(b[5], b[6])?;
    let day = d2(b[8], b[9])?;
    let hour = d2(b[11], b[12])?;
    let minute = d2(b[14], b[15])?;
    let second = d2(b[17], b[18])?;
    let dt = jiff::civil::DateTime::new(year, month, day, hour, minute, second, 0).ok()?;
    jiff::tz::Offset::UTC.to_timestamp(dt).ok()
}

/// Parse an xs:dateTime string into a `jiff::Timestamp`.
pub fn parse_datetime(s: &str) -> Result<Timestamp, XmlError> {
    if let Some(ts) = parse_utc_datetime_fast(s) {
        return Ok(ts);
    }
    if !s.contains('[') && !s.contains(']') {
        // Try RFC 3339 format first (most common in SAML)
        if let Ok(ts) = s.parse::<Timestamp>() {
            return Ok(ts);
        }
        // Try the common xs:dateTime format without timezone offset (assumed UTC)
        if let Ok(tm) = jiff::fmt::strtime::parse("%Y-%m-%dT%H:%M:%S%.f", s) {
            if let Ok(dt) = tm.to_datetime() {
                if let Ok(ts) = jiff::tz::Offset::UTC.to_timestamp(dt) {
                    return Ok(ts);
                }
            }
        }
    }
    Err(XmlError::InvalidDateTime(s.to_string()))
}

/// Format a `jiff::Timestamp` into a 20-byte stack buffer as
/// `YYYY-MM-DDTHH:MM:SSZ` when the UTC year is in `0000..=9999`.
///
/// Why this returns `Cow<'a, str>` into a caller-owned `[u8; 20]`: SAML
/// responses and metadata emit multiple timestamps per message (`IssueInstant`,
/// `NotBefore`, `NotOnOrAfter`, `AuthnInstant`, `validUntil`), and writing the
/// fixed ASCII digits on the stack avoids both heap allocation and `strftime`
/// format-string interpretation. Years outside `0000..=9999` fall back to
/// `strftime`.
#[inline]
pub(crate) fn format_datetime_cow<'a>(dt: &Timestamp, buf: &'a mut [u8; 20]) -> Cow<'a, str> {
    let civil = jiff::tz::Offset::UTC.to_datetime(*dt);
    let year = civil.year();
    if (0..=9999).contains(&year) {
        let y = year as u16;
        buf[0] = b'0' + (y / 1000) as u8;
        buf[1] = b'0' + ((y / 100) % 10) as u8;
        buf[2] = b'0' + ((y / 10) % 10) as u8;
        buf[3] = b'0' + (y % 10) as u8;
        buf[4] = b'-';
        let mo = civil.month() as u8;
        buf[5] = b'0' + (mo / 10);
        buf[6] = b'0' + (mo % 10);
        buf[7] = b'-';
        let d = civil.day() as u8;
        buf[8] = b'0' + (d / 10);
        buf[9] = b'0' + (d % 10);
        buf[10] = b'T';
        let h = civil.hour() as u8;
        buf[11] = b'0' + (h / 10);
        buf[12] = b'0' + (h % 10);
        buf[13] = b':';
        let mi = civil.minute() as u8;
        buf[14] = b'0' + (mi / 10);
        buf[15] = b'0' + (mi % 10);
        buf[16] = b':';
        let s = civil.second() as u8;
        buf[17] = b'0' + (s / 10);
        buf[18] = b'0' + (s % 10);
        buf[19] = b'Z';
        // Every byte written above is ASCII (`0`-`9`, `-`, `T`, `:`, `Z`).
        Cow::Borrowed(std::str::from_utf8(buf).expect("ASCII timestamp"))
    } else {
        Cow::Owned(dt.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
    }
}

/// Format an `i64` into a stack buffer without heap allocation.
///
/// Used by XML serializers (`AttributeValue::Integer`, endpoint indexes, counts)
/// so emitting numeric attributes/text never allocates a temporary `String`.
#[inline]
pub(crate) fn format_i64_buf(val: i64, buf: &mut [u8; 20]) -> &str {
    let neg = val < 0;
    let mut n = val.unsigned_abs();
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    std::str::from_utf8(&buf[pos..]).expect("ASCII decimal digits")
}

/// Format a `u64` into a 20-byte stack buffer without heap allocation.
///
/// Why 20 bytes: `u64::MAX` (`18446744073709551615`) is exactly 20 decimal
/// digits, so any unsigned integer fits on the stack with zero allocations
/// when serializing SAML counts, endpoint indexes, or proxy limits.
#[inline]
pub(crate) fn format_u64_buf(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[pos..]).expect("ASCII decimal digits")
}

/// Format a `jiff::Timestamp` as xs:dateTime string (ISO 8601 / RFC 3339).
pub fn format_datetime(dt: &Timestamp) -> String {
    let mut buf = [0u8; 20];
    format_datetime_cow(dt, &mut buf).into_owned()
}

/// The earliest instant [`format_datetime`] writes as a valid `xs:dateTime`
/// (`0001-01-01T00:00:00Z`; XML Schema 1.0 has no year zero).
pub(crate) fn first_wire_instant() -> Timestamp {
    jiff::tz::Offset::UTC
        .to_timestamp(jiff::civil::date(1, 1, 1).at(0, 0, 0, 0))
        .expect("0001-01-01T00:00:00Z is a valid instant")
}

/// The last whole-second instant [`format_datetime`] writes as a valid `xs:dateTime`.
///
/// `jiff::Timestamp::MAX` ends at `9999-12-30T22:00:00.999999999Z`, so the last
/// whole-second UTC instant representable on the wire is `9999-12-30T22:00:00Z`.
pub(crate) fn latest_wire_instant() -> Timestamp {
    Timestamp::from_second(Timestamp::MAX.as_second())
        .expect("9999-12-30T22:00:00Z is a valid instant")
}

/// `start + length`, if the result can be written as an `xs:dateTime` (years
/// 0001-9999; XML Schema 1.0 has no year zero). `None` for an overflow, an
/// underflow, or a date `jiff` has (year 0 or negative years) that the wire
/// format cannot carry.
pub(crate) fn checked_wire_add(start: Timestamp, length: SignedDuration) -> Option<Timestamp> {
    start
        .checked_add(length)
        .ok()
        .filter(|ts| *ts >= first_wire_instant() && *ts <= latest_wire_instant())
}

/// Parse an optional boolean attribute value.
/// Accepts "true", "1", "false", "0" per xs:boolean.
pub fn parse_optional_bool_attr(
    doc: &Document<'_>,
    node: NodeId,
    attr_name: &str,
) -> Result<Option<bool>, XmlError> {
    match optional_attribute(doc, node, attr_name) {
        Some(value) => match value {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            _ => Err(XmlError::InvalidBoolean(value.to_string())),
        },
        None => Ok(None),
    }
}

/// Parse a boolean attribute with a default value.
pub fn parse_bool_attr_or(
    doc: &Document<'_>,
    node: NodeId,
    attr_name: &str,
    default: bool,
) -> Result<bool, XmlError> {
    Ok(parse_optional_bool_attr(doc, node, attr_name)?.unwrap_or(default))
}

/// Parse an optional u16 attribute value.
pub fn parse_optional_u16_attr(
    doc: &Document<'_>,
    node: NodeId,
    attr_name: &str,
) -> Result<Option<u16>, XmlError> {
    match optional_attribute(doc, node, attr_name) {
        Some(value) => {
            let n = value
                .parse::<u16>()
                .map_err(|_| XmlError::InvalidInteger(value.to_string()))?;
            Ok(Some(n))
        }
        None => Ok(None),
    }
}

/// Parse an optional u32 attribute value.
pub fn parse_optional_u32_attr(
    doc: &Document<'_>,
    node: NodeId,
    attr_name: &str,
) -> Result<Option<u32>, XmlError> {
    match optional_attribute(doc, node, attr_name) {
        Some(value) => {
            let n = value
                .parse::<u32>()
                .map_err(|_| XmlError::InvalidInteger(value.to_string()))?;
            Ok(Some(n))
        }
        None => Ok(None),
    }
}

/// Get the text content of a required child element.
pub fn required_child_text<'a>(
    doc: &'a Document<'a>,
    parent: NodeId,
    namespace_uri: &str,
    local_name: &str,
) -> Result<String, XmlError> {
    let child = find_child_element(doc, parent, namespace_uri, local_name).ok_or_else(|| {
        let parent_name = doc
            .element_qname_parts(parent)
            .map(|(_, _, local)| local.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        XmlError::MissingElement {
            parent: parent_name,
            element: local_name.to_string(),
        }
    })?;
    Ok(doc.text_content_deep(child))
}

/// Get the text content of an optional child element.
pub fn optional_child_text<'a>(
    doc: &'a Document<'a>,
    parent: NodeId,
    namespace_uri: &str,
    local_name: &str,
) -> Option<String> {
    find_child_element(doc, parent, namespace_uri, local_name)
        .map(|child| doc.text_content_deep(child))
}

/// Verify that an element has the expected namespace and local name.
#[inline]
pub fn verify_element(
    doc: &Document<'_>,
    node: NodeId,
    expected_ns: &str,
    expected_local: &str,
) -> Result<(), XmlError> {
    let (ns, _, local) = doc
        .element_qname_parts(node)
        .ok_or(XmlError::NotAnElement)?;
    if ns == Some(expected_ns) && local == expected_local {
        Ok(())
    } else {
        Err(XmlError::UnexpectedElement(format!(
            "Expected {{{}}}:{}, found {{{}}}:{}",
            expected_ns,
            expected_local,
            ns.unwrap_or(""),
            local,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_datetime_rfc3339() {
        let dt = jiff::tz::Offset::UTC.to_datetime(parse_datetime("2024-01-15T10:30:00Z").unwrap());
        assert_eq!(dt.year(), 2024);
        assert_eq!(dt.month(), 1);
        assert_eq!(dt.day(), 15);
    }

    #[test]
    fn test_parse_datetime_with_offset() {
        let dt =
            jiff::tz::Offset::UTC.to_datetime(parse_datetime("2024-01-15T10:30:00+01:00").unwrap());
        // Converted to UTC: 09:30
        assert_eq!(dt.hour(), 9);
    }

    #[test]
    fn test_parse_datetime_invalid() {
        assert!(parse_datetime("not-a-date").is_err());
    }

    #[test]
    fn test_format_datetime() {
        let dt = parse_datetime("2024-01-15T10:30:00Z").unwrap();
        assert_eq!(format_datetime(&dt), "2024-01-15T10:30:00Z");
    }

    #[test]
    fn test_find_child_element() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Issuer>https://idp.example.com</saml:Issuer></samlp:Response>"#;
        let doc = uppsala::parse(xml).unwrap();
        let root = doc.document_element().unwrap();
        let issuer = find_child_element(
            &doc,
            root,
            "urn:oasis:names:tc:SAML:2.0:assertion",
            "Issuer",
        );
        assert!(issuer.is_some());
        let text = doc.text_content_deep(issuer.unwrap());
        assert_eq!(text, "https://idp.example.com");
    }

    #[test]
    fn test_find_child_element_not_found() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"></samlp:Response>"#;
        let doc = uppsala::parse(xml).unwrap();
        let root = doc.document_element().unwrap();
        let result = find_child_element(
            &doc,
            root,
            "urn:oasis:names:tc:SAML:2.0:assertion",
            "Issuer",
        );
        assert!(result.is_none());
    }

    #[test]
    fn test_required_attribute() {
        let xml = r#"<Response ID="_123" Version="2.0"/>"#;
        let doc = uppsala::parse(xml).unwrap();
        let root = doc.document_element().unwrap();
        assert_eq!(required_attribute(&doc, root, "ID").unwrap(), "_123");
        assert_eq!(required_attribute(&doc, root, "Version").unwrap(), "2.0");
        assert!(required_attribute(&doc, root, "Missing").is_err());
    }

    #[test]
    fn checked_wire_add_stays_within_years_1_to_9999() {
        let first = first_wire_instant();
        let last = latest_wire_instant();
        let one = SignedDuration::from_secs(1);

        // Both edges are writable; one step outside either is not.
        assert_eq!(checked_wire_add(first, SignedDuration::ZERO), Some(first));
        assert_eq!(checked_wire_add(last, SignedDuration::ZERO), Some(last));
        assert_eq!(
            checked_wire_add(last, one),
            None,
            "past latest wire instant"
        );
        // XML Schema 1.0 has no year zero, though `jiff` does.
        let year_zero = first - one;
        assert_eq!(jiff::tz::Offset::UTC.to_datetime(year_zero).year(), 0);
        assert_eq!(checked_wire_add(first, -one), None, "year 0000");
        // Beyond what `jiff` holds at all.
        assert_eq!(
            checked_wire_add(last, SignedDuration::from_secs(9_000_000_000_000)),
            None
        );
        assert_eq!(
            checked_wire_add(first, SignedDuration::from_secs(-9_000_000_000_000)),
            None
        );
    }
}
