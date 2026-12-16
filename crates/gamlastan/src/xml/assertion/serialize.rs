// SamlSerialize implementations for owned assertion types.
//
// Each impl serializes the owned SAML type to XML using the uppsala XmlWriter.

use uppsala::XmlWriter;

use crate::core::assertion::attribute::{Attribute, AttributeStatement, AttributeValue};
use crate::core::assertion::authn::{AuthnContext, AuthnStatement, SubjectLocality};
use crate::core::assertion::authz::{Action, AuthzDecisionStatement, Evidence};
use crate::core::assertion::conditions::{AudienceRestriction, Conditions, ProxyRestriction};
use crate::core::assertion::issuer::Issuer;
use crate::core::assertion::name_id::{NameId, NameIdOrEncryptedId, NameIdPolicy};
use crate::core::assertion::subject::{Subject, SubjectConfirmation, SubjectConfirmationData};
use crate::core::assertion::types::{Advice, Assertion};
use crate::core::namespace::SAML_ASSERTION_NS;

use crate::xml::error::XmlError;
use crate::xml::helpers::{format_datetime_cow, format_i64_buf, format_u64_buf};
use crate::xml::serialize::SamlSerialize;

// ── Issuer ──────────────────────────────────────────────────────────────────

impl SamlSerialize for Issuer {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        // Stack-allocated attribute array avoids a heap Vec per element.
        let mut attrs = [("", ""); 3];
        let mut len = 0;
        if let Some(ref format) = self.format {
            attrs[len] = ("Format", format.as_str());
            len += 1;
        }
        if let Some(ref nq) = self.name_qualifier {
            attrs[len] = ("NameQualifier", nq.as_str());
            len += 1;
        }
        if let Some(ref spnq) = self.sp_name_qualifier {
            attrs[len] = ("SPNameQualifier", spnq.as_str());
            len += 1;
        }
        w.start_element("saml:Issuer", &attrs[..len]);
        w.text(&self.value);
        w.end_element("saml:Issuer");
        Ok(())
    }
}

// ── NameId ──────────────────────────────────────────────────────────────────

impl SamlSerialize for NameId {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        let mut attrs = [("", ""); 4];
        let mut len = 0;
        if let Some(ref format) = self.format {
            attrs[len] = ("Format", format.as_str());
            len += 1;
        }
        if let Some(ref nq) = self.name_qualifier {
            attrs[len] = ("NameQualifier", nq.as_str());
            len += 1;
        }
        if let Some(ref spnq) = self.sp_name_qualifier {
            attrs[len] = ("SPNameQualifier", spnq.as_str());
            len += 1;
        }
        if let Some(ref spid) = self.sp_provided_id {
            attrs[len] = ("SPProvidedID", spid.as_str());
            len += 1;
        }
        w.start_element("saml:NameID", &attrs[..len]);
        w.text(&self.value);
        w.end_element("saml:NameID");
        Ok(())
    }
}

// ── NameIdOrEncryptedId ─────────────────────────────────────────────────────

impl SamlSerialize for NameIdOrEncryptedId {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        match self {
            NameIdOrEncryptedId::NameId(name_id) => name_id.to_xml(w),
            NameIdOrEncryptedId::EncryptedId(encrypted_id) => {
                // Write the raw encrypted XML
                let raw_str = std::str::from_utf8(&encrypted_id.raw)
                    .map_err(|e| XmlError::SerializationError(e.to_string()))?;
                w.raw(raw_str);
                Ok(())
            }
        }
    }
}

// ── NameIdPolicy ────────────────────────────────────────────────────────────

impl SamlSerialize for NameIdPolicy {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        let mut attrs = [("", ""); 3];
        let mut len = 0;
        if let Some(ref format) = self.format {
            attrs[len] = ("Format", format.as_str());
            len += 1;
        }
        if let Some(ref spnq) = self.sp_name_qualifier {
            attrs[len] = ("SPNameQualifier", spnq.as_str());
            len += 1;
        }
        if self.allow_create {
            attrs[len] = ("AllowCreate", "true");
            len += 1;
        }
        w.empty_element("samlp:NameIDPolicy", &attrs[..len]);
        Ok(())
    }
}

// ── SubjectConfirmationData ─────────────────────────────────────────────────

impl SamlSerialize for SubjectConfirmationData {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        // Format timestamps onto stack buffers and borrow existing string fields
        // directly, eliminating per-field String clones and Vec allocation.
        let mut nb_buf = [0u8; 20];
        let mut nooa_buf = [0u8; 20];
        let nb_str = self
            .not_before
            .as_ref()
            .map(|t| format_datetime_cow(t, &mut nb_buf));
        let nooa_str = self
            .not_on_or_after
            .as_ref()
            .map(|t| format_datetime_cow(t, &mut nooa_buf));

        let mut attrs = [("", ""); 5];
        let mut len = 0;
        if let Some(ref nb) = nb_str {
            attrs[len] = ("NotBefore", nb.as_ref());
            len += 1;
        }
        if let Some(ref nooa) = nooa_str {
            attrs[len] = ("NotOnOrAfter", nooa.as_ref());
            len += 1;
        }
        if let Some(ref recipient) = self.recipient {
            attrs[len] = ("Recipient", recipient.as_str());
            len += 1;
        }
        if let Some(ref irt) = self.in_response_to {
            attrs[len] = ("InResponseTo", irt.as_str());
            len += 1;
        }
        if let Some(ref addr) = self.address {
            attrs[len] = ("Address", addr.as_str());
            len += 1;
        }
        if self.key_info_x509_certs.is_empty() {
            w.empty_element("saml:SubjectConfirmationData", &attrs[..len]);
        } else {
            // KeyInfoConfirmationDataType (Holder-of-Key)
            w.start_element("saml:SubjectConfirmationData", &attrs[..len]);
            w.start_element(
                "ds:KeyInfo",
                &[("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")],
            );
            w.start_element("ds:X509Data", &[]);
            for cert in &self.key_info_x509_certs {
                w.start_element("ds:X509Certificate", &[]);
                w.text(cert);
                w.end_element("ds:X509Certificate");
            }
            w.end_element("ds:X509Data");
            w.end_element("ds:KeyInfo");
            w.end_element("saml:SubjectConfirmationData");
        }
        Ok(())
    }
}

// ── SubjectConfirmation ─────────────────────────────────────────────────────

impl SamlSerialize for SubjectConfirmation {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element(
            "saml:SubjectConfirmation",
            &[("Method", self.method.as_str())],
        );
        if let Some(ref name_id) = self.name_id {
            name_id.to_xml(w)?;
        }
        if let Some(ref scd) = self.subject_confirmation_data {
            scd.to_xml(w)?;
        }
        w.end_element("saml:SubjectConfirmation");
        Ok(())
    }
}

// ── Subject ─────────────────────────────────────────────────────────────────

impl SamlSerialize for Subject {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element("saml:Subject", &[]);
        if let Some(ref name_id) = self.name_id {
            name_id.to_xml(w)?;
        }
        for sc in &self.subject_confirmations {
            sc.to_xml(w)?;
        }
        w.end_element("saml:Subject");
        Ok(())
    }
}

// ── AudienceRestriction ─────────────────────────────────────────────────────

impl SamlSerialize for AudienceRestriction {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element("saml:AudienceRestriction", &[]);
        for audience in &self.audiences {
            w.start_element("saml:Audience", &[]);
            w.text(audience);
            w.end_element("saml:Audience");
        }
        w.end_element("saml:AudienceRestriction");
        Ok(())
    }
}

// ── ProxyRestriction ────────────────────────────────────────────────────────

impl SamlSerialize for ProxyRestriction {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        let mut count_buf = [0u8; 20];
        let mut attrs = [("", ""); 1];
        let mut len = 0;
        if let Some(count) = self.count {
            attrs[len] = ("Count", format_u64_buf(u64::from(count), &mut count_buf));
            len += 1;
        }
        w.start_element("saml:ProxyRestriction", &attrs[..len]);
        for audience in &self.audiences {
            w.start_element("saml:Audience", &[]);
            w.text(audience);
            w.end_element("saml:Audience");
        }
        w.end_element("saml:ProxyRestriction");
        Ok(())
    }
}

// ── Conditions ──────────────────────────────────────────────────────────────

impl SamlSerialize for Conditions {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        let mut nb_buf = [0u8; 20];
        let mut nooa_buf = [0u8; 20];
        let nb_str = self
            .not_before
            .as_ref()
            .map(|t| format_datetime_cow(t, &mut nb_buf));
        let nooa_str = self
            .not_on_or_after
            .as_ref()
            .map(|t| format_datetime_cow(t, &mut nooa_buf));

        let mut attrs = [("", ""); 2];
        let mut len = 0;
        if let Some(ref nb) = nb_str {
            attrs[len] = ("NotBefore", nb.as_ref());
            len += 1;
        }
        if let Some(ref nooa) = nooa_str {
            attrs[len] = ("NotOnOrAfter", nooa.as_ref());
            len += 1;
        }
        w.start_element("saml:Conditions", &attrs[..len]);
        for ar in &self.audience_restrictions {
            ar.to_xml(w)?;
        }
        if self.one_time_use {
            w.empty_element("saml:OneTimeUse", &[]);
        }
        if let Some(ref pr) = self.proxy_restriction {
            pr.to_xml(w)?;
        }
        w.end_element("saml:Conditions");
        Ok(())
    }
}

// ── SubjectLocality ─────────────────────────────────────────────────────────

impl SamlSerialize for SubjectLocality {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        let mut attrs = [("", ""); 2];
        let mut len = 0;
        if let Some(ref addr) = self.address {
            attrs[len] = ("Address", addr.as_str());
            len += 1;
        }
        if let Some(ref dns) = self.dns_name {
            attrs[len] = ("DNSName", dns.as_str());
            len += 1;
        }
        w.empty_element("saml:SubjectLocality", &attrs[..len]);
        Ok(())
    }
}

// ── AuthnContext ────────────────────────────────────────────────────────────

impl SamlSerialize for AuthnContext {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element("saml:AuthnContext", &[]);
        if let Some(ref class_ref) = self.authn_context_class_ref {
            w.start_element("saml:AuthnContextClassRef", &[]);
            w.text(class_ref);
            w.end_element("saml:AuthnContextClassRef");
        }
        if let Some(ref decl_ref) = self.authn_context_decl_ref {
            w.start_element("saml:AuthnContextDeclRef", &[]);
            w.text(decl_ref);
            w.end_element("saml:AuthnContextDeclRef");
        }
        for authority in &self.authenticating_authorities {
            w.start_element("saml:AuthenticatingAuthority", &[]);
            w.text(authority);
            w.end_element("saml:AuthenticatingAuthority");
        }
        w.end_element("saml:AuthnContext");
        Ok(())
    }
}

// ── AuthnStatement ──────────────────────────────────────────────────────────

impl SamlSerialize for AuthnStatement {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        let mut instant_buf = [0u8; 20];
        let mut snooa_buf = [0u8; 20];
        let instant_str = format_datetime_cow(&self.authn_instant, &mut instant_buf);
        let snooa_str = self
            .session_not_on_or_after
            .as_ref()
            .map(|t| format_datetime_cow(t, &mut snooa_buf));

        let mut attrs = [("", ""); 3];
        attrs[0] = ("AuthnInstant", instant_str.as_ref());
        let mut len = 1;
        if let Some(ref si) = self.session_index {
            attrs[len] = ("SessionIndex", si.as_str());
            len += 1;
        }
        if let Some(ref snooa) = snooa_str {
            attrs[len] = ("SessionNotOnOrAfter", snooa.as_ref());
            len += 1;
        }
        w.start_element("saml:AuthnStatement", &attrs[..len]);
        if let Some(ref sl) = self.subject_locality {
            sl.to_xml(w)?;
        }
        self.authn_context.to_xml(w)?;
        w.end_element("saml:AuthnStatement");
        Ok(())
    }
}

// ── Action ──────────────────────────────────────────────────────────────────

impl SamlSerialize for Action {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element("saml:Action", &[("Namespace", self.namespace.as_str())]);
        w.text(&self.value);
        w.end_element("saml:Action");
        Ok(())
    }
}

// ── Evidence ────────────────────────────────────────────────────────────────

impl SamlSerialize for Evidence {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element("saml:Evidence", &[]);
        for id_ref in &self.assertion_id_refs {
            w.start_element("saml:AssertionIDRef", &[]);
            w.text(id_ref);
            w.end_element("saml:AssertionIDRef");
        }
        for uri_ref in &self.assertion_uri_refs {
            w.start_element("saml:AssertionURIRef", &[]);
            w.text(uri_ref);
            w.end_element("saml:AssertionURIRef");
        }
        w.end_element("saml:Evidence");
        Ok(())
    }
}

// ── AuthzDecisionStatement ──────────────────────────────────────────────────

impl SamlSerialize for AuthzDecisionStatement {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element(
            "saml:AuthzDecisionStatement",
            &[
                ("Resource", self.resource.as_str()),
                ("Decision", self.decision.as_str()),
            ],
        );
        for action in &self.actions {
            action.to_xml(w)?;
        }
        if let Some(ref evidence) = self.evidence {
            evidence.to_xml(w)?;
        }
        w.end_element("saml:AuthzDecisionStatement");
        Ok(())
    }
}

// ── AttributeValue ──────────────────────────────────────────────────────────

// Pre-rendered static opening/closing tags for AttributeValue. All attribute
// names and values in these tags are compile-time constants, so writing them
// via `XmlWriter::raw` emits bit-for-bit identical XML while avoiding per-value
// `seen_attrs` Vec allocation, QName validation, and static URI escaping inside
// `XmlWriter::start_element`.
const ATTR_VAL_OPEN_STRING: &str = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:string">"#;
const ATTR_VAL_OPEN_INTEGER: &str = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:integer">"#;
const ATTR_VAL_OPEN_BOOLEAN: &str = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:boolean">"#;
const ATTR_VAL_OPEN_DATETIME: &str = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:dateTime">"#;
const ATTR_VAL_OPEN_BASE64: &str = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:base64Binary">"#;
const ATTR_VAL_NULL: &str = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true"/>"#;
const ATTR_VAL_CLOSE: &str = "</saml:AttributeValue>";

impl SamlSerialize for AttributeValue {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        match self {
            AttributeValue::String(s) => {
                w.raw(ATTR_VAL_OPEN_STRING);
                w.text(s);
                w.raw(ATTR_VAL_CLOSE);
            }
            AttributeValue::Integer(i) => {
                w.raw(ATTR_VAL_OPEN_INTEGER);
                let mut int_buf = [0u8; 20];
                w.text(format_i64_buf(*i, &mut int_buf));
                w.raw(ATTR_VAL_CLOSE);
            }
            AttributeValue::Boolean(b) => {
                w.raw(ATTR_VAL_OPEN_BOOLEAN);
                w.raw(if *b { "true" } else { "false" });
                w.raw(ATTR_VAL_CLOSE);
            }
            AttributeValue::DateTime(dt) => {
                w.raw(ATTR_VAL_OPEN_DATETIME);
                w.text(dt);
                w.raw(ATTR_VAL_CLOSE);
            }
            AttributeValue::Base64(data) => {
                w.raw(ATTR_VAL_OPEN_BASE64);
                let encoded = std::str::from_utf8(data).unwrap_or("");
                w.text(encoded);
                w.raw(ATTR_VAL_CLOSE);
            }
            AttributeValue::NameId(name_id) => {
                w.raw("<saml:AttributeValue>");
                name_id.to_xml(w)?;
                w.raw(ATTR_VAL_CLOSE);
            }
            AttributeValue::Xml(data) => {
                // Raw XML content injected verbatim
                let raw_str = std::str::from_utf8(data)
                    .map_err(|e| XmlError::SerializationError(e.to_string()))?;
                w.raw(raw_str);
            }
            AttributeValue::Null => {
                w.raw(ATTR_VAL_NULL);
            }
        }
        Ok(())
    }
}

// ── Attribute ───────────────────────────────────────────────────────────────

impl SamlSerialize for Attribute {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        // Stack array avoids one heap Vec allocation per serialized Attribute
        // (256+ allocations eliminated on attribute-heavy SAML assertions).
        let mut attrs = [("", ""); 3];
        attrs[0] = ("Name", self.name.as_str());
        let mut len = 1;
        if let Some(ref nf) = self.name_format {
            attrs[len] = ("NameFormat", nf.as_str());
            len += 1;
        }
        if let Some(ref fn_) = self.friendly_name {
            attrs[len] = ("FriendlyName", fn_.as_str());
            len += 1;
        }
        w.start_element("saml:Attribute", &attrs[..len]);
        for value in &self.values {
            value.to_xml(w)?;
        }
        w.raw("</saml:Attribute>");
        Ok(())
    }
}

// ── AttributeStatement ──────────────────────────────────────────────────────

impl SamlSerialize for AttributeStatement {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.raw("<saml:AttributeStatement>");
        for attr in &self.attributes {
            attr.to_xml(w)?;
        }
        w.raw("</saml:AttributeStatement>");
        Ok(())
    }
}

// ── Advice ──────────────────────────────────────────────────────────────────

impl SamlSerialize for Advice {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        w.start_element("saml:Advice", &[]);
        for id_ref in &self.assertion_id_refs {
            w.start_element("saml:AssertionIDRef", &[]);
            w.text(id_ref);
            w.end_element("saml:AssertionIDRef");
        }
        for uri_ref in &self.assertion_uri_refs {
            w.start_element("saml:AssertionURIRef", &[]);
            w.text(uri_ref);
            w.end_element("saml:AssertionURIRef");
        }
        for assertion in &self.assertions {
            assertion.to_xml(w)?;
        }
        for encrypted in &self.encrypted_assertions {
            let raw_str = std::str::from_utf8(&encrypted.raw)
                .map_err(|e| XmlError::SerializationError(e.to_string()))?;
            w.raw(raw_str);
        }
        w.end_element("saml:Advice");
        Ok(())
    }
}

// ── Assertion ───────────────────────────────────────────────────────────────

impl SamlSerialize for Assertion {
    fn to_xml(&self, w: &mut XmlWriter) -> Result<(), XmlError> {
        let mut instant_buf = [0u8; 20];
        let instant_str = format_datetime_cow(&self.issue_instant, &mut instant_buf);
        w.start_element(
            "saml:Assertion",
            &[
                ("xmlns:saml", SAML_ASSERTION_NS),
                ("ID", &self.id),
                ("Version", self.version.as_str()),
                ("IssueInstant", instant_str.as_ref()),
            ],
        );
        self.issuer.to_xml(w)?;
        // Note: Signature is NOT serialized here - it's added by the signing layer
        if let Some(ref subject) = self.subject {
            subject.to_xml(w)?;
        }
        if let Some(ref conditions) = self.conditions {
            conditions.to_xml(w)?;
        }
        if let Some(ref advice) = self.advice {
            advice.to_xml(w)?;
        }
        for stmt in &self.authn_statements {
            stmt.to_xml(w)?;
        }
        for stmt in &self.authz_decision_statements {
            stmt.to_xml(w)?;
        }
        for stmt in &self.attribute_statements {
            stmt.to_xml(w)?;
        }
        w.end_element("saml:Assertion");
        Ok(())
    }

    fn to_xml_string(&self) -> Result<String, XmlError> {
        let mut writer = XmlWriter::with_capacity(estimate_assertion_xml_size(self));
        self.to_xml(&mut writer)?;
        Ok(writer.into_string())
    }

    fn to_xml_document(&self) -> Result<String, XmlError> {
        let mut writer = XmlWriter::with_capacity(estimate_assertion_xml_size(self) + 48);
        writer.write_declaration();
        self.to_xml(&mut writer)?;
        Ok(writer.into_string())
    }
}

/// Estimate the serialized XML byte length of an `Assertion` so `XmlWriter`
/// can allocate once without repeated growth reallocations.
pub(crate) fn estimate_assertion_xml_size(assertion: &Assertion) -> usize {
    let mut size = 768 + assertion.issuer.value.len();
    for stmt in &assertion.attribute_statements {
        for attr in &stmt.attributes {
            size += 128 + attr.name.len() + attr.values.len() * 192;
        }
    }
    size
}
