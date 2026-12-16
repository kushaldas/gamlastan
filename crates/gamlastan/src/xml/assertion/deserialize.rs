// SamlDeserialize implementations for borrowed assertion types.
//
// Each impl deserializes from an uppsala Document node into the zero-copy
// borrowed SAML type, with all &str fields borrowing from the document buffer.

use uppsala::{Document, NodeId, NodeKindTag};

use crate::core::assertion::attribute::{AttributeRef, AttributeStatementRef, AttributeValueRef};
use crate::core::assertion::authn::{AuthnContextRef, AuthnStatementRef, SubjectLocalityRef};
use crate::core::assertion::authz::{
    ActionRef, AuthzDecisionStatementRef, DecisionType, EvidenceRef,
};
use crate::core::assertion::conditions::{
    AudienceRestrictionRef, ConditionsRef, ProxyRestrictionRef,
};
use crate::core::assertion::issuer::IssuerRef;
use crate::core::assertion::name_id::{
    EncryptedIdRef, NameIdOrEncryptedIdRef, NameIdPolicyRef, NameIdRef,
};
use crate::core::assertion::subject::{
    SubjectConfirmationDataRef, SubjectConfirmationRef, SubjectRef,
};
use crate::core::assertion::types::{AdviceRef, AssertionRef, EncryptedAssertionRef};
use crate::core::identifiers::SamlVersion;
use crate::core::namespace::{SAML_ASSERTION_NS, XMLDSIG_NS, XSI_NS};

use crate::xml::deserialize::SamlDeserialize;
use crate::xml::error::XmlError;
use crate::xml::helpers::{
    find_child_element, find_child_elements, optional_attribute, parse_datetime_attr,
    parse_optional_bool_attr, parse_optional_datetime_attr, parse_optional_u32_attr,
    required_attribute, verify_element,
};

// ── Issuer ──────────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for IssuerRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Issuer")?;
        let format = optional_attribute(doc, node, "Format");
        let name_qualifier = optional_attribute(doc, node, "NameQualifier");
        let sp_name_qualifier = optional_attribute(doc, node, "SPNameQualifier");
        // Use element_text for zero-copy text content.
        let value = doc.element_text(node).unwrap_or("");
        Ok(IssuerRef {
            value,
            format,
            name_qualifier,
            sp_name_qualifier,
        })
    }
}

// ── NameId ──────────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for NameIdRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "NameID")?;
        let value = doc.element_text(node).unwrap_or("");
        let format = optional_attribute(doc, node, "Format");
        let name_qualifier = optional_attribute(doc, node, "NameQualifier");
        let sp_name_qualifier = optional_attribute(doc, node, "SPNameQualifier");
        let sp_provided_id = optional_attribute(doc, node, "SPProvidedID");
        Ok(NameIdRef {
            value,
            format,
            name_qualifier,
            sp_name_qualifier,
            sp_provided_id,
        })
    }
}

// ── NameIdOrEncryptedId ─────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for NameIdOrEncryptedIdRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        // Use zero-materialization QName inspection so compact documents keep
        // their lazy view cache empty.
        let (_, _, local) = doc
            .element_qname_parts(node)
            .ok_or(XmlError::NotAnElement)?;
        match local {
            "NameID" => {
                let name_id = NameIdRef::from_xml(doc, node)?;
                Ok(NameIdOrEncryptedIdRef::NameId(name_id))
            }
            "EncryptedID" => {
                // Store raw XML bytes for later decryption via zero-copy node_source
                let raw = doc.node_source(node).map(|s| s.as_bytes()).unwrap_or(b"");
                Ok(NameIdOrEncryptedIdRef::EncryptedId(EncryptedIdRef { raw }))
            }
            _ => Err(XmlError::UnexpectedElement(format!(
                "Expected NameID or EncryptedID, found {}",
                local
            ))),
        }
    }
}

// ── NameIdPolicy ────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for NameIdPolicyRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        let format = optional_attribute(doc, node, "Format");
        let sp_name_qualifier = optional_attribute(doc, node, "SPNameQualifier");
        let allow_create = parse_optional_bool_attr(doc, node, "AllowCreate")?.unwrap_or(false);
        Ok(NameIdPolicyRef {
            format,
            sp_name_qualifier,
            allow_create,
        })
    }
}

// ── SubjectConfirmationData ─────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for SubjectConfirmationDataRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        let not_before = parse_optional_datetime_attr(doc, node, "NotBefore")?;
        let not_on_or_after = parse_optional_datetime_attr(doc, node, "NotOnOrAfter")?;
        let recipient = optional_attribute(doc, node, "Recipient");
        let in_response_to = optional_attribute(doc, node, "InResponseTo");
        let address = optional_attribute(doc, node, "Address");

        // KeyInfoConfirmationDataType (Holder-of-Key): one or more ds:KeyInfo
        // children, each possibly carrying X509Data/X509Certificate.
        // Skip the child scan completely when SubjectConfirmationData is empty
        // (the common bearer-confirmation case).
        let mut key_info_x509_certs = Vec::new();
        if doc.first_content_child(node).is_some() {
            for key_info in doc.children_iter(node) {
                if doc.element_qname_parts(key_info) != Some((Some(XMLDSIG_NS), None, "KeyInfo"))
                    && !doc
                        .element_qname_parts(key_info)
                        .is_some_and(|(ns, _, l)| ns == Some(XMLDSIG_NS) && l == "KeyInfo")
                {
                    continue;
                }
                for x509_data in doc.children_iter(key_info) {
                    if !doc
                        .element_qname_parts(x509_data)
                        .is_some_and(|(ns, _, l)| ns == Some(XMLDSIG_NS) && l == "X509Data")
                    {
                        continue;
                    }
                    for cert in doc.children_iter(x509_data) {
                        if !doc.element_qname_parts(cert).is_some_and(|(ns, _, l)| {
                            ns == Some(XMLDSIG_NS) && l == "X509Certificate"
                        }) {
                            continue;
                        }
                        let text = doc.text_content_deep(cert);
                        let normalized: String =
                            text.chars().filter(|c| !c.is_whitespace()).collect();
                        if !normalized.is_empty() {
                            key_info_x509_certs.push(normalized);
                        }
                    }
                }
            }
        }

        Ok(SubjectConfirmationDataRef {
            not_before,
            not_on_or_after,
            recipient,
            in_response_to,
            address,
            key_info_x509_certs,
        })
    }
}

// ── SubjectConfirmation ─────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for SubjectConfirmationRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "SubjectConfirmation")?;
        let method = required_attribute(doc, node, "Method")?;

        // Single pass over SubjectConfirmation children avoids scanning the
        // sibling list three separate times.
        let mut name_id_node = None;
        let mut encrypted_id_node = None;
        let mut scd_node = None;
        for child in doc.children_iter(node) {
            if let Some((Some(SAML_ASSERTION_NS), _, local)) = doc.element_qname_parts(child) {
                match local {
                    "NameID" if name_id_node.is_none() => name_id_node = Some(child),
                    "EncryptedID" if encrypted_id_node.is_none() => encrypted_id_node = Some(child),
                    "SubjectConfirmationData" if scd_node.is_none() => scd_node = Some(child),
                    _ => {}
                }
            }
        }
        let name_id = name_id_node
            .or(encrypted_id_node)
            .map(|n| NameIdOrEncryptedIdRef::from_xml(doc, n))
            .transpose()?;
        let subject_confirmation_data = scd_node
            .map(|n| SubjectConfirmationDataRef::from_xml(doc, n))
            .transpose()?;

        Ok(SubjectConfirmationRef {
            method,
            name_id,
            subject_confirmation_data,
        })
    }
}

// ── Subject ─────────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for SubjectRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Subject")?;

        // Single pass over Subject children (no throwaway Vec<NodeId>).
        let mut name_id_node = None;
        let mut encrypted_id_node = None;
        let mut subject_confirmations = Vec::new();
        for child in doc.children_iter(node) {
            if let Some((Some(SAML_ASSERTION_NS), _, local)) = doc.element_qname_parts(child) {
                match local {
                    "NameID" if name_id_node.is_none() => name_id_node = Some(child),
                    "EncryptedID" if encrypted_id_node.is_none() => encrypted_id_node = Some(child),
                    "SubjectConfirmation" => {
                        subject_confirmations.push(SubjectConfirmationRef::from_xml(doc, child)?);
                    }
                    _ => {}
                }
            }
        }
        let name_id = name_id_node
            .or(encrypted_id_node)
            .map(|n| NameIdOrEncryptedIdRef::from_xml(doc, n))
            .transpose()?;

        Ok(SubjectRef {
            name_id,
            subject_confirmations,
        })
    }
}

// ── AudienceRestriction ─────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AudienceRestrictionRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "AudienceRestriction")?;
        let audience_nodes = find_child_elements(doc, node, SAML_ASSERTION_NS, "Audience");
        let mut audiences = Vec::with_capacity(audience_nodes.len());
        for aud_node in audience_nodes {
            audiences.push(doc.element_text(aud_node).unwrap_or(""));
        }
        Ok(AudienceRestrictionRef { audiences })
    }
}

// ── ProxyRestriction ────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for ProxyRestrictionRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "ProxyRestriction")?;
        let count = parse_optional_u32_attr(doc, node, "Count")?;
        let audience_nodes = find_child_elements(doc, node, SAML_ASSERTION_NS, "Audience");
        let mut audiences = Vec::with_capacity(audience_nodes.len());
        for aud_node in audience_nodes {
            audiences.push(doc.element_text(aud_node).unwrap_or(""));
        }
        Ok(ProxyRestrictionRef { count, audiences })
    }
}

// ── Conditions ──────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for ConditionsRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Conditions")?;
        let not_before = parse_optional_datetime_attr(doc, node, "NotBefore")?;
        let not_on_or_after = parse_optional_datetime_attr(doc, node, "NotOnOrAfter")?;

        // Single pass over Conditions children (avoids 3 scans and throwaway Vec).
        let mut audience_restrictions = Vec::new();
        let mut one_time_use = false;
        let mut proxy_restriction_node = None;
        for child in doc.children_iter(node) {
            if let Some((Some(SAML_ASSERTION_NS), _, local)) = doc.element_qname_parts(child) {
                match local {
                    "AudienceRestriction" => {
                        audience_restrictions.push(AudienceRestrictionRef::from_xml(doc, child)?);
                    }
                    "OneTimeUse" => one_time_use = true,
                    "ProxyRestriction" if proxy_restriction_node.is_none() => {
                        proxy_restriction_node = Some(child);
                    }
                    _ => {}
                }
            }
        }
        let proxy_restriction = proxy_restriction_node
            .map(|n| ProxyRestrictionRef::from_xml(doc, n))
            .transpose()?;

        Ok(ConditionsRef {
            not_before,
            not_on_or_after,
            audience_restrictions,
            one_time_use,
            proxy_restriction,
        })
    }
}

// ── SubjectLocality ─────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for SubjectLocalityRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        let address = optional_attribute(doc, node, "Address");
        let dns_name = optional_attribute(doc, node, "DNSName");
        Ok(SubjectLocalityRef { address, dns_name })
    }
}

// ── AuthnContext ────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AuthnContextRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "AuthnContext")?;

        // AuthnContextClassRef
        let authn_context_class_ref =
            find_child_element(doc, node, SAML_ASSERTION_NS, "AuthnContextClassRef")
                .map(|n| doc.element_text(n).unwrap_or(""));

        // AuthnContextDeclRef
        let authn_context_decl_ref =
            find_child_element(doc, node, SAML_ASSERTION_NS, "AuthnContextDeclRef")
                .map(|n| doc.element_text(n).unwrap_or(""));

        // AuthenticatingAuthority elements
        let auth_nodes =
            find_child_elements(doc, node, SAML_ASSERTION_NS, "AuthenticatingAuthority");
        let mut authenticating_authorities = Vec::with_capacity(auth_nodes.len());
        for auth_node in auth_nodes {
            authenticating_authorities.push(doc.element_text(auth_node).unwrap_or(""));
        }

        Ok(AuthnContextRef {
            authn_context_class_ref,
            authn_context_decl_ref,
            authenticating_authorities,
        })
    }
}

// ── AuthnStatement ──────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AuthnStatementRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "AuthnStatement")?;
        let authn_instant = parse_datetime_attr(doc, node, "AuthnInstant")?;
        let session_index = optional_attribute(doc, node, "SessionIndex");
        let session_not_on_or_after =
            parse_optional_datetime_attr(doc, node, "SessionNotOnOrAfter")?;

        // SubjectLocality
        let subject_locality = find_child_element(doc, node, SAML_ASSERTION_NS, "SubjectLocality")
            .map(|n| SubjectLocalityRef::from_xml(doc, n))
            .transpose()?;

        // AuthnContext (required)
        let authn_context_node = find_child_element(doc, node, SAML_ASSERTION_NS, "AuthnContext")
            .ok_or_else(|| XmlError::MissingElement {
            parent: "AuthnStatement".to_string(),
            element: "AuthnContext".to_string(),
        })?;
        let authn_context = AuthnContextRef::from_xml(doc, authn_context_node)?;

        Ok(AuthnStatementRef {
            authn_instant,
            session_index,
            session_not_on_or_after,
            subject_locality,
            authn_context,
        })
    }
}

// ── Action ──────────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for ActionRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Action")?;
        let namespace = required_attribute(doc, node, "Namespace")?;
        let value = doc.element_text(node).unwrap_or("");
        Ok(ActionRef { namespace, value })
    }
}

// ── Evidence ────────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for EvidenceRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Evidence")?;

        let id_ref_nodes = find_child_elements(doc, node, SAML_ASSERTION_NS, "AssertionIDRef");
        let mut assertion_id_refs = Vec::with_capacity(id_ref_nodes.len());
        for n in id_ref_nodes {
            assertion_id_refs.push(doc.element_text(n).unwrap_or(""));
        }

        let uri_ref_nodes = find_child_elements(doc, node, SAML_ASSERTION_NS, "AssertionURIRef");
        let mut assertion_uri_refs = Vec::with_capacity(uri_ref_nodes.len());
        for n in uri_ref_nodes {
            assertion_uri_refs.push(doc.element_text(n).unwrap_or(""));
        }

        Ok(EvidenceRef {
            assertion_id_refs,
            assertion_uri_refs,
        })
    }
}

// ── AuthzDecisionStatement ──────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AuthzDecisionStatementRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "AuthzDecisionStatement")?;
        let resource = required_attribute(doc, node, "Resource")?;
        let decision_str = required_attribute(doc, node, "Decision")?;
        let decision: DecisionType =
            decision_str
                .parse()
                .map_err(|_| XmlError::InvalidAttributeValue {
                    element: "AuthzDecisionStatement".to_string(),
                    attribute: "Decision".to_string(),
                    value: decision_str.to_string(),
                })?;

        let action_nodes = find_child_elements(doc, node, SAML_ASSERTION_NS, "Action");
        let mut actions = Vec::with_capacity(action_nodes.len());
        for action_node in action_nodes {
            actions.push(ActionRef::from_xml(doc, action_node)?);
        }

        let evidence = find_child_element(doc, node, SAML_ASSERTION_NS, "Evidence")
            .map(|n| EvidenceRef::from_xml(doc, n))
            .transpose()?;

        Ok(AuthzDecisionStatementRef {
            resource,
            decision,
            actions,
            evidence,
        })
    }
}

// ── AttributeValue ──────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AttributeValueRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        // Guard attribute lookups with the O(1) zero-materialization
        // `has_attributes` check: plain string AttributeValues carry no
        // attributes at all, avoiding view-cache materialization and XSI scans.
        if doc.has_attributes(node) {
            if let Some(nil_val) = doc.get_attribute_ns(node, XSI_NS, "nil") {
                if nil_val == "true" || nil_val == "1" {
                    return Ok(AttributeValueRef::Null);
                }
            }
            if let Some(xsi_type) = doc.get_attribute_ns(node, XSI_NS, "type") {
                // Handle common XSD types
                if xsi_type.ends_with(":integer") || xsi_type == "integer" {
                    let text = doc.element_text(node).unwrap_or("");
                    let val = text
                        .parse::<i64>()
                        .map_err(|_| XmlError::InvalidInteger(text.to_string()))?;
                    return Ok(AttributeValueRef::Integer(val));
                }
                if xsi_type.ends_with(":boolean") || xsi_type == "boolean" {
                    let text = doc.element_text(node).unwrap_or("");
                    let val = match text {
                        "true" | "1" => true,
                        "false" | "0" => false,
                        _ => {
                            return Err(XmlError::InvalidBoolean(text.to_string()));
                        }
                    };
                    return Ok(AttributeValueRef::Boolean(val));
                }
                if xsi_type.ends_with(":dateTime") || xsi_type == "dateTime" {
                    let text = doc.element_text(node).unwrap_or("");
                    return Ok(AttributeValueRef::DateTime(text));
                }
                if xsi_type.ends_with(":base64Binary") || xsi_type == "base64Binary" {
                    let text = doc.element_text(node).unwrap_or("");
                    return Ok(AttributeValueRef::Base64(text.as_bytes()));
                }
            }
        }

        // `first_content_child` checks the compact node's `FLAG_HAS_CONTENT_CHILD`
        // bit in O(1), skipping child iteration completely for leaf text values.
        if doc.first_content_child(node).is_some() {
            let mut first_elem = None;
            let mut elem_count = 0usize;
            for child in doc.children_iter(node) {
                if doc.node_kind_tag_of(child) == Some(NodeKindTag::Element) {
                    if first_elem.is_none() {
                        first_elem = Some(child);
                    }
                    elem_count += 1;
                    if elem_count > 1 {
                        break;
                    }
                }
            }
            if let Some(only_elem) = first_elem {
                // A single <saml:NameID> child is a NameID-valued attribute
                // (eduPersonTargetedID, KeyInfoConfirmationData-style values).
                if elem_count == 1
                    && doc
                        .element_qname_parts(only_elem)
                        .is_some_and(|(ns, _, l)| ns == Some(SAML_ASSERTION_NS) && l == "NameID")
                {
                    return Ok(AttributeValueRef::NameId(NameIdRef::from_xml(
                        doc, only_elem,
                    )?));
                }
                // Contains XML elements - store as raw XML bytes
                let raw = doc.node_source(node).map(|s| s.as_bytes()).unwrap_or(b"");
                return Ok(AttributeValueRef::Xml(raw));
            }
        }

        // Default: treat as string
        let text = doc.element_text(node).unwrap_or("");
        Ok(AttributeValueRef::Str(text))
    }
}

// ── Attribute ───────────────────────────────────────────────────────────────

/// Internal zero-materialization Attribute deserializer sharing the parent's
/// pre-resolved `SAML_ASSERTION_NS` interned namespace ID.
///
/// Using `for_each_attribute` reads `Name`, `NameFormat`, and `FriendlyName` in
/// a single scan over the compact attribute slice instead of three separate
/// linear lookups.
#[inline]
fn deserialize_attribute_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    saml_ns_id: Option<u16>,
    compact: bool,
) -> Result<AttributeRef<'a>, XmlError> {
    let mut name: Option<&'a str> = None;
    let mut name_format: Option<&'a str> = None;
    let mut friendly_name: Option<&'a str> = None;
    doc.for_each_attribute(node, |_, local, val| match local {
        "Name" if name.is_none() => name = Some(val),
        "NameFormat" if name_format.is_none() => name_format = Some(val),
        "FriendlyName" if friendly_name.is_none() => friendly_name = Some(val),
        _ => {}
    });
    let name = name.ok_or_else(|| XmlError::MissingAttribute {
        element: "Attribute".to_string(),
        attribute: "Name".to_string(),
    })?;

    // Most SAML attributes carry exactly one AttributeValue; pre-sizing to 1
    // avoids over-allocating capacity 4 for every single-valued attribute.
    let mut values = Vec::with_capacity(usize::from(doc.first_content_child(node).is_some()));
    for child in doc.children_iter(node) {
        let is_value = if compact {
            let Some(ns_id) = saml_ns_id else {
                break;
            };
            doc.element_ns_id_and_local(child)
                .is_some_and(|(id, _, local)| id == ns_id && local == "AttributeValue")
        } else {
            doc.element_qname_parts(child)
                .is_some_and(|(ns, _, local)| {
                    ns == Some(SAML_ASSERTION_NS) && local == "AttributeValue"
                })
        };
        if is_value {
            values.push(AttributeValueRef::from_xml(doc, child)?);
        }
    }

    Ok(AttributeRef {
        name,
        name_format,
        friendly_name,
        values,
    })
}

impl<'a> SamlDeserialize<'a> for AttributeRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Attribute")?;
        let compact = doc.is_compact();
        let saml_ns_id = if compact {
            doc.resolve_namespace_id(SAML_ASSERTION_NS)
        } else {
            None
        };
        deserialize_attribute_ref(doc, node, saml_ns_id, compact)
    }
}

// ── AttributeStatement ──────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AttributeStatementRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "AttributeStatement")?;
        let compact = doc.is_compact();
        let saml_ns_id = if compact {
            doc.resolve_namespace_id(SAML_ASSERTION_NS)
        } else {
            None
        };
        // Pre-size the attribute vector once from the content child count so
        // 256-attribute assertions do not reallocate 7 times.
        let mut attributes = Vec::with_capacity(doc.content_child_count(node));
        for child in doc.children_iter(node) {
            let is_attr = if compact {
                let Some(ns_id) = saml_ns_id else {
                    break;
                };
                doc.element_ns_id_and_local(child)
                    .is_some_and(|(id, _, local)| id == ns_id && local == "Attribute")
            } else {
                doc.element_qname_parts(child)
                    .is_some_and(|(ns, _, local)| {
                        ns == Some(SAML_ASSERTION_NS) && local == "Attribute"
                    })
            };
            if is_attr {
                attributes.push(deserialize_attribute_ref(doc, child, saml_ns_id, compact)?);
            }
        }
        Ok(AttributeStatementRef { attributes })
    }
}

// ── Assertion ───────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AssertionRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Assertion")?;
        let id = required_attribute(doc, node, "ID")?;
        let version_str = required_attribute(doc, node, "Version")?;
        let version = SamlVersion::try_from_str(version_str).ok_or_else(|| {
            XmlError::InvalidAttributeValue {
                element: "Assertion".to_string(),
                attribute: "Version".to_string(),
                value: version_str.to_string(),
            }
        })?;
        let issue_instant = parse_datetime_attr(doc, node, "IssueInstant")?;

        // Single pass over Assertion children: replaces 8 separate child scans
        // and 3 intermediate Vec<NodeId> allocations while preserving exact
        // validation order (required Issuer checked before child deserialization).
        let mut issuer_node = None;
        let mut has_signature = false;
        let mut subject_node = None;
        let mut conditions_node = None;
        let mut advice_node = None;
        let mut authn_statements = Vec::new();
        let mut authz_decision_statements = Vec::new();
        let mut attribute_statements = Vec::new();

        for child in doc.children_iter(node) {
            let Some((ns, _, local)) = doc.element_qname_parts(child) else {
                continue;
            };
            if ns == Some(SAML_ASSERTION_NS) {
                match local {
                    "Issuer" if issuer_node.is_none() => issuer_node = Some(child),
                    "Subject" if subject_node.is_none() => subject_node = Some(child),
                    "Conditions" if conditions_node.is_none() => conditions_node = Some(child),
                    "Advice" if advice_node.is_none() => advice_node = Some(child),
                    "AuthnStatement" => {
                        authn_statements.push(AuthnStatementRef::from_xml(doc, child)?);
                    }
                    "AuthzDecisionStatement" => {
                        authz_decision_statements
                            .push(AuthzDecisionStatementRef::from_xml(doc, child)?);
                    }
                    "AttributeStatement" => {
                        attribute_statements.push(AttributeStatementRef::from_xml(doc, child)?);
                    }
                    _ => {}
                }
            } else if ns == Some(XMLDSIG_NS) && local == "Signature" {
                has_signature = true;
            }
        }

        let issuer_node = issuer_node.ok_or_else(|| XmlError::MissingElement {
            parent: "Assertion".to_string(),
            element: "Issuer".to_string(),
        })?;
        let issuer = IssuerRef::from_xml(doc, issuer_node)?;
        let subject = subject_node
            .map(|n| SubjectRef::from_xml(doc, n))
            .transpose()?;
        let conditions = conditions_node
            .map(|n| ConditionsRef::from_xml(doc, n))
            .transpose()?;
        let advice = advice_node
            .map(|n| AdviceRef::from_xml(doc, n))
            .transpose()?;

        Ok(AssertionRef {
            id,
            issue_instant,
            version,
            issuer,
            has_signature,
            subject,
            conditions,
            advice,
            authn_statements,
            authz_decision_statements,
            attribute_statements,
        })
    }
}

// ── Advice ──────────────────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for AdviceRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "Advice")?;

        let assertion_id_refs = find_child_elements(doc, node, SAML_ASSERTION_NS, "AssertionIDRef")
            .into_iter()
            .filter_map(|n| doc.element_text(n))
            .collect();
        let assertion_uri_refs =
            find_child_elements(doc, node, SAML_ASSERTION_NS, "AssertionURIRef")
                .into_iter()
                .filter_map(|n| doc.element_text(n))
                .collect();

        let assertion_nodes = find_child_elements(doc, node, SAML_ASSERTION_NS, "Assertion");
        let mut assertions = Vec::with_capacity(assertion_nodes.len());
        for a_node in assertion_nodes {
            assertions.push(AssertionRef::from_xml(doc, a_node)?);
        }

        let encrypted_nodes =
            find_child_elements(doc, node, SAML_ASSERTION_NS, "EncryptedAssertion");
        let mut encrypted_assertions = Vec::with_capacity(encrypted_nodes.len());
        for e_node in encrypted_nodes {
            encrypted_assertions.push(EncryptedAssertionRef::from_xml(doc, e_node)?);
        }

        Ok(AdviceRef {
            assertion_id_refs,
            assertion_uri_refs,
            assertions,
            encrypted_assertions,
        })
    }
}

// ── EncryptedAssertion ──────────────────────────────────────────────────────

impl<'a> SamlDeserialize<'a> for EncryptedAssertionRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_ASSERTION_NS, "EncryptedAssertion")?;
        let raw = doc.node_source(node).map(|s| s.as_bytes()).unwrap_or(b"");
        Ok(EncryptedAssertionRef { raw })
    }
}
