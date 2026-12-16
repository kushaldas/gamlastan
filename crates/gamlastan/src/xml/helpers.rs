// gamlastan xml helper functions for XML element navigation and attribute access.
//
// These functions simplify namespace-aware element lookup and attribute extraction
// when deserializing SAML XML using the uppsala library.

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
    let found = find_child_elements(doc, parent, namespace_uri, local_name);
    match found.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(*only)),
        _ => Err(XmlError::UnexpectedElement(format!(
            "{local_name} must occur at most once, found {}",
            found.len()
        ))),
    }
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
pub fn required_attribute<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    attr_name: &str,
) -> Result<&'a str, XmlError> {
    let elem = doc.element(node).ok_or(XmlError::NotAnElement)?;
    doc.get_attribute(node, attr_name)
        .ok_or_else(|| XmlError::MissingAttribute {
            element: elem.name.local_name.to_string(),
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

/// Parse an xs:dateTime string into a `jiff::Timestamp`.
pub fn parse_datetime(s: &str) -> Result<Timestamp, XmlError> {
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

/// Format a `jiff::Timestamp` as xs:dateTime string (ISO 8601 / RFC 3339).
pub fn format_datetime(dt: &Timestamp) -> String {
    dt.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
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
            .element(parent)
            .map(|e| e.name.local_name.to_string())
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
pub fn verify_element(
    doc: &Document<'_>,
    node: NodeId,
    expected_ns: &str,
    expected_local: &str,
) -> Result<(), XmlError> {
    let elem = doc.element(node).ok_or(XmlError::NotAnElement)?;
    if elem.matches_name_ns(expected_ns, expected_local) {
        Ok(())
    } else {
        let local = elem.name.local_name.as_ref();
        let ns = elem.name.namespace_uri.as_ref().map(|c| c.as_ref());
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
