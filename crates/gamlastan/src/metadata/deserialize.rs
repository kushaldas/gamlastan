// SamlDeserialize implementations for metadata Ref types.
//
// Each impl deserializes from an uppsala Document node into the zero-copy
// borrowed SAML metadata type, with all &str fields borrowing from the
// document buffer.
//
// Performance design (matching uppsala 0.12's compact-arena DOM):
// - Never call `doc.element(node)` on hot paths, because that materializes
//   uppsala's lazy `view_cache` (`OnceLock<NodeData>` + `Vec<Attribute>`).
// - Resolve the 4 metadata namespace URIs to compact 12-bit `u16` IDs once per
//   document (`MdNsIds`) so per-child matching is a single integer compare.
// - Walk each element's direct children in a single pass instead of calling
//   `find_child_element` / `find_child_elements` 10-16 times per descriptor.
//
// References:
// - saml-metadata-2.0-os Sections 2.2-2.5
// - Errata: E62, E68, E69, E76, E91

use uppsala::{Document, NodeId};

use crate::core::assertion::attribute::{AttributeRef, AttributeValueRef};
use crate::core::namespace::{SAML_ASSERTION_NS, SAML_METADATA_NS, XMLDSIG_NS, XMLENC_NS};

use crate::xml::deserialize::SamlDeserialize;
use crate::xml::error::XmlError;
use crate::xml::helpers::{
    optional_attribute, parse_optional_bool_attr, parse_optional_datetime_attr,
    parse_optional_u16_attr, required_attribute, verify_element,
};

use crate::metadata::types::additional::AdditionalMetadataLocationRef;
use crate::metadata::types::affiliation::AffiliationDescriptorRef;
use crate::metadata::types::attr_authority::AttributeAuthorityDescriptorRef;
use crate::metadata::types::authn_authority::AuthnAuthorityDescriptorRef;
use crate::metadata::types::contact::{ContactPersonRef, ContactType};
use crate::metadata::types::endpoint::{EndpointRef, IndexedEndpointRef};
use crate::metadata::types::entity_descriptor::{
    EntitiesDescriptorRef, EntityDescriptorRef, EntityRolesRef, MetadataChildRef,
};
use crate::metadata::types::extensions::ExtensionsRef;
use crate::metadata::types::idp::IdpSsoDescriptorRef;
use crate::metadata::types::key_descriptor::{EncryptionMethodRef, KeyDescriptorRef, KeyUse};
use crate::metadata::types::localized::{LocalizedNameRef, LocalizedUriRef};
use crate::metadata::types::organization::OrganizationRef;
use crate::metadata::types::pdp::PdpDescriptorRef;
use crate::metadata::types::role_descriptor::{RoleDescriptorBaseRef, SsoDescriptorBaseRef};
use crate::metadata::types::sp::{
    AttributeConsumingServiceRef, RequestedAttributeRef, SpSsoDescriptorRef,
};

/// XML namespace for xml:lang attribute.
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Pre-resolved interned namespace IDs for compact `uppsala` documents.
///
/// Resolving these once at the metadata entry point replaces millions of
/// 36-byte namespace URI string comparisons on large aggregates (such as the
/// 95 MB eduGAIN feed) with `u16` equality checks.
#[derive(Clone, Copy)]
struct MdNsIds {
    compact: bool,
    md: Option<u16>,
    saml: Option<u16>,
    dsig: Option<u16>,
    xenc: Option<u16>,
}

/// Namespace classification of a direct child element during single-pass
/// metadata deserialization.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MdNs {
    Md,
    Saml,
    Dsig,
    Xenc,
    Other,
}

impl MdNsIds {
    /// Resolve all metadata-relevant namespace URIs once for `doc`.
    #[inline]
    fn resolve(doc: &Document<'_>) -> Self {
        let compact = doc.is_compact();
        if compact {
            Self {
                compact: true,
                md: doc.resolve_namespace_id(SAML_METADATA_NS),
                saml: doc.resolve_namespace_id(SAML_ASSERTION_NS),
                dsig: doc.resolve_namespace_id(XMLDSIG_NS),
                xenc: doc.resolve_namespace_id(XMLENC_NS),
            }
        } else {
            Self {
                compact: false,
                md: None,
                saml: None,
                dsig: None,
                xenc: None,
            }
        }
    }

    /// Classify `node` as `(MdNs, local_name)` without materializing `doc`'s
    /// lazy view cache. Returns `None` for non-element nodes.
    #[inline]
    fn classify<'a>(&self, doc: &'a Document<'a>, node: NodeId) -> Option<(MdNs, &'a str)> {
        if self.compact {
            let (ns_id, _, local) = doc.element_ns_id_and_local(node)?;
            let ns = if Some(ns_id) == self.md {
                MdNs::Md
            } else if Some(ns_id) == self.saml {
                MdNs::Saml
            } else if Some(ns_id) == self.dsig {
                MdNs::Dsig
            } else if Some(ns_id) == self.xenc {
                MdNs::Xenc
            } else {
                MdNs::Other
            };
            Some((ns, local))
        } else {
            let (ns_uri, _, local) = doc.element_qname_parts(node)?;
            let ns = match ns_uri {
                Some(SAML_METADATA_NS) => MdNs::Md,
                Some(SAML_ASSERTION_NS) => MdNs::Saml,
                Some(XMLDSIG_NS) => MdNs::Dsig,
                Some(XMLENC_NS) => MdNs::Xenc,
                _ => MdNs::Other,
            };
            Some((ns, local))
        }
    }
}

// ── Endpoint ───────────────────────────────────────────────────────────────

/// Deserialize an EndpointRef from any element with EndpointType attributes.
/// Does NOT verify the element name since it's used for various endpoint elements.
#[inline]
fn deserialize_endpoint_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
) -> Result<EndpointRef<'a>, XmlError> {
    let binding = required_attribute(doc, node, "Binding")?;
    let location = required_attribute(doc, node, "Location")?;
    let response_location = optional_attribute(doc, node, "ResponseLocation");
    Ok(EndpointRef {
        binding,
        location,
        response_location,
    })
}

/// Deserialize an IndexedEndpointRef from any element with IndexedEndpointType attributes.
#[inline]
fn deserialize_indexed_endpoint_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
) -> Result<IndexedEndpointRef<'a>, XmlError> {
    let endpoint = deserialize_endpoint_ref(doc, node)?;
    let index =
        parse_optional_u16_attr(doc, node, "index")?.ok_or_else(|| XmlError::MissingAttribute {
            element: doc
                .element_qname_parts(node)
                .map(|(_, _, local)| local.to_string())
                .unwrap_or_default(),
            attribute: "index".to_string(),
        })?;
    let is_default = parse_optional_bool_attr(doc, node, "isDefault")?;
    Ok(IndexedEndpointRef {
        endpoint,
        index,
        is_default,
    })
}

// ── Localized types ────────────────────────────────────────────────────────

/// Read `xml:lang` without materializing `doc`'s view cache.
#[inline]
fn localized_lang<'a>(doc: &'a Document<'a>, node: NodeId) -> &'a str {
    doc.get_attribute_ns(node, XML_NS, "lang")
        .or_else(|| optional_attribute(doc, node, "xml:lang"))
        .unwrap_or("en")
}

/// Deserialize a localized name element (`OrganizationName`,
/// `OrganizationDisplayName`, `ServiceName`, `ServiceDescription`) using
/// zero-materialization attribute and text accessors.
#[inline]
fn deserialize_localized_name_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
) -> Result<LocalizedNameRef<'a>, XmlError> {
    let lang = localized_lang(doc, node);
    let value = doc.element_text(node).unwrap_or("");
    Ok(LocalizedNameRef { lang, value })
}

/// Deserialize a localized URI element (`OrganizationURL`) using
/// zero-materialization attribute and text accessors.
#[inline]
fn deserialize_localized_uri_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
) -> Result<LocalizedUriRef<'a>, XmlError> {
    let lang = localized_lang(doc, node);
    let value = doc.element_text(node).unwrap_or("");
    Ok(LocalizedUriRef { lang, value })
}

// ── Extensions ─────────────────────────────────────────────────────────────

/// Capture the raw source slice of an `<md:Extensions>` element without
/// re-serializing or copying its bytes.
#[inline]
fn deserialize_extensions_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
) -> Result<ExtensionsRef<'a>, XmlError> {
    // Store the raw XML source of the Extensions element's children.
    // We use node_source for the whole element.
    let raw_xml = doc.node_source(node).unwrap_or("");
    Ok(ExtensionsRef { raw_xml })
}

// ── EncryptionMethod ───────────────────────────────────────────────────────

/// Deserialize `<md:EncryptionMethod>` (or `<xenc:EncryptionMethod>`) in a
/// single child pass, preferring metadata-namespace `KeySize`/`OAEPparams`
/// over XML-Enc-namespace fallbacks per SAML Metadata 2.4.1.1.
fn deserialize_encryption_method_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<EncryptionMethodRef<'a>, XmlError> {
    let algorithm = required_attribute(doc, node, "Algorithm")?;
    let mut md_key_size = None;
    let mut xenc_key_size = None;
    let mut md_oaep = None;
    let mut xenc_oaep = None;

    // Only scan children when the element is non-empty (most EncryptionMethod
    // tags are self-closing).
    if doc.first_content_child(node).is_some() {
        for child in doc.children_iter(node) {
            let Some((cns, local)) = ns.classify(doc, child) else {
                continue;
            };
            match (cns, local) {
                (MdNs::Md, "KeySize") if md_key_size.is_none() => md_key_size = Some(child),
                (MdNs::Xenc, "KeySize") if xenc_key_size.is_none() => xenc_key_size = Some(child),
                (MdNs::Md, "OAEPparams") if md_oaep.is_none() => md_oaep = Some(child),
                (MdNs::Xenc, "OAEPparams") if xenc_oaep.is_none() => xenc_oaep = Some(child),
                _ => {}
            }
        }
    }

    let key_size = md_key_size
        .or(xenc_key_size)
        .map(|n| {
            let text = doc.element_text(n).unwrap_or("");
            text.parse::<u32>()
                .map_err(|_| XmlError::InvalidInteger(text.to_string()))
        })
        .transpose()?;
    let oaep_params = md_oaep
        .or(xenc_oaep)
        .map(|n| doc.element_text(n).unwrap_or(""));

    Ok(EncryptionMethodRef {
        algorithm,
        key_size,
        oaep_params,
    })
}

// ── KeyDescriptor ──────────────────────────────────────────────────────────

/// Deserialize `<md:KeyDescriptor>` in a single pass over its direct children.
///
/// Metadata-namespace `EncryptionMethod` entries are collected ahead of
/// `xenc:EncryptionMethod` entries to preserve the exact ordering of the
/// original two-pass lookup without walking the child list twice.
fn deserialize_key_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<KeyDescriptorRef<'a>, XmlError> {
    let use_ = optional_attribute(doc, node, "use")
        .map(|s| {
            s.parse::<KeyUse>()
                .map_err(|_| XmlError::InvalidAttributeValue {
                    element: "KeyDescriptor".to_string(),
                    attribute: "use".to_string(),
                    value: s.to_string(),
                })
        })
        .transpose()?;

    let mut key_info_xml: &'a str = "";
    let mut saw_key_info = false;
    let mut encryption_methods = Vec::new();
    let mut xenc_encryption_methods = Vec::new();

    for child in doc.children_iter(node) {
        let Some((cns, local)) = ns.classify(doc, child) else {
            continue;
        };
        match (cns, local) {
            (MdNs::Dsig, "KeyInfo") if !saw_key_info => {
                saw_key_info = true;
                key_info_xml = doc.node_source(child).unwrap_or("");
            }
            (MdNs::Md, "EncryptionMethod") => {
                encryption_methods.push(deserialize_encryption_method_ref(doc, child, ns)?);
            }
            (MdNs::Xenc, "EncryptionMethod") => {
                xenc_encryption_methods.push(deserialize_encryption_method_ref(doc, child, ns)?);
            }
            _ => {}
        }
    }
    if !xenc_encryption_methods.is_empty() {
        encryption_methods.extend(xenc_encryption_methods);
    }

    Ok(KeyDescriptorRef {
        use_,
        key_info_xml,
        encryption_methods,
    })
}

// ── Organization ───────────────────────────────────────────────────────────

/// Deserialize `<md:Organization>` in a single pass over its direct children,
/// avoiding four separate child-list traversals per entity in large aggregates.
fn deserialize_organization_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<OrganizationRef<'a>, XmlError> {
    let mut extensions = None;
    let mut organization_names = Vec::new();
    let mut organization_display_names = Vec::new();
    let mut organization_urls = Vec::new();

    for child in doc.children_iter(node) {
        let Some((MdNs::Md, local)) = ns.classify(doc, child) else {
            continue;
        };
        match local {
            "Extensions" if extensions.is_none() => {
                extensions = Some(deserialize_extensions_ref(doc, child)?);
            }
            "OrganizationName" => {
                organization_names.push(deserialize_localized_name_ref(doc, child)?);
            }
            "OrganizationDisplayName" => {
                organization_display_names.push(deserialize_localized_name_ref(doc, child)?);
            }
            "OrganizationURL" => {
                organization_urls.push(deserialize_localized_uri_ref(doc, child)?);
            }
            _ => {}
        }
    }

    Ok(OrganizationRef {
        extensions,
        organization_names,
        organization_display_names,
        organization_urls,
    })
}

// ── ContactPerson ──────────────────────────────────────────────────────────

/// Deserialize `<md:ContactPerson>` in a single pass over its direct children
/// (reusing the document-level `MdNsIds` to avoid repeated namespace URI scans).
fn deserialize_contact_person_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<ContactPersonRef<'a>, XmlError> {
    let contact_type_str = required_attribute(doc, node, "contactType")?;
    let contact_type: ContactType =
        contact_type_str
            .parse()
            .map_err(|_| XmlError::InvalidAttributeValue {
                element: "ContactPerson".to_string(),
                attribute: "contactType".to_string(),
                value: contact_type_str.to_string(),
            })?;

    let mut extensions = None;
    let mut company = None;
    let mut given_name = None;
    let mut sur_name = None;
    let mut email_addresses = Vec::new();
    let mut telephone_numbers = Vec::new();

    for child in doc.children_iter(node) {
        let Some((MdNs::Md, local)) = ns.classify(doc, child) else {
            continue;
        };
        match local {
            "Extensions" if extensions.is_none() => {
                extensions = Some(deserialize_extensions_ref(doc, child)?);
            }
            "Company" if company.is_none() => {
                company = Some(doc.element_text(child).unwrap_or(""));
            }
            "GivenName" if given_name.is_none() => {
                given_name = Some(doc.element_text(child).unwrap_or(""));
            }
            "SurName" if sur_name.is_none() => {
                sur_name = Some(doc.element_text(child).unwrap_or(""));
            }
            "EmailAddress" => {
                email_addresses.push(doc.element_text(child).unwrap_or(""));
            }
            "TelephoneNumber" => {
                telephone_numbers.push(doc.element_text(child).unwrap_or(""));
            }
            _ => {}
        }
    }

    Ok(ContactPersonRef {
        contact_type,
        extensions,
        company,
        given_name,
        sur_name,
        email_addresses,
        telephone_numbers,
    })
}

// ── AdditionalMetadataLocation ─────────────────────────────────────────────

/// Deserialize `<md:AdditionalMetadataLocation>` without materializing
/// `uppsala`'s view cache.
#[inline]
fn deserialize_additional_metadata_location_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
) -> Result<AdditionalMetadataLocationRef<'a>, XmlError> {
    let namespace = required_attribute(doc, node, "namespace")?;
    let location = doc.element_text(node).unwrap_or("");
    Ok(AdditionalMetadataLocationRef {
        namespace,
        location,
    })
}

// ── RoleDescriptorBase & SsoDescriptorBase (attribute helpers) ──────────────

/// Parse the attributes shared by every `RoleDescriptorType` element without
/// touching its children (children are dispatched in a single fused pass by
/// each concrete role descriptor).
fn parse_role_descriptor_attrs<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
) -> Result<RoleDescriptorBaseRef<'a>, XmlError> {
    let id = optional_attribute(doc, node, "ID");
    let valid_until = parse_optional_datetime_attr(doc, node, "validUntil")?;
    let cache_duration = optional_attribute(doc, node, "cacheDuration");
    let error_url = optional_attribute(doc, node, "errorURL");
    let pse_str = required_attribute(doc, node, "protocolSupportEnumeration")?;
    let protocol_support_enumeration: Vec<&str> = pse_str.split_whitespace().collect();

    Ok(RoleDescriptorBaseRef {
        id,
        valid_until,
        cache_duration,
        protocol_support_enumeration,
        error_url,
        extensions: None,
        key_descriptors: Vec::new(),
        organization: None,
        contact_persons: Vec::new(),
    })
}

/// Dispatch a child belonging to `RoleDescriptorBase` (returns `true` if handled).
#[inline]
fn handle_role_base_child<'a>(
    doc: &'a Document<'a>,
    child: NodeId,
    local: &str,
    ns: MdNsIds,
    base: &mut RoleDescriptorBaseRef<'a>,
) -> Result<bool, XmlError> {
    match local {
        "Extensions" => {
            if base.extensions.is_none() {
                base.extensions = Some(deserialize_extensions_ref(doc, child)?);
            }
            Ok(true)
        }
        "KeyDescriptor" => {
            base.key_descriptors
                .push(deserialize_key_descriptor_ref(doc, child, ns)?);
            Ok(true)
        }
        "Organization" => {
            if base.organization.is_none() {
                base.organization = Some(deserialize_organization_ref(doc, child, ns)?);
            }
            Ok(true)
        }
        "ContactPerson" => {
            base.contact_persons
                .push(deserialize_contact_person_ref(doc, child, ns)?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Dispatch a child belonging to `SSODescriptorType` (returns `true` if handled).
#[inline]
fn handle_sso_base_child<'a>(
    doc: &'a Document<'a>,
    child: NodeId,
    local: &str,
    ns: MdNsIds,
    sso_base: &mut SsoDescriptorBaseRef<'a>,
) -> Result<bool, XmlError> {
    if handle_role_base_child(doc, child, local, ns, &mut sso_base.base)? {
        return Ok(true);
    }
    match local {
        "ArtifactResolutionService" => {
            sso_base
                .artifact_resolution_services
                .push(deserialize_indexed_endpoint_ref(doc, child)?);
            Ok(true)
        }
        "SingleLogoutService" => {
            sso_base
                .single_logout_services
                .push(deserialize_endpoint_ref(doc, child)?);
            Ok(true)
        }
        "ManageNameIDService" => {
            sso_base
                .manage_name_id_services
                .push(deserialize_endpoint_ref(doc, child)?);
            Ok(true)
        }
        "NameIDFormat" => {
            sso_base
                .name_id_formats
                .push(doc.element_text(child).unwrap_or(""));
            Ok(true)
        }
        _ => Ok(false),
    }
}

// ── IdpSsoDescriptor ───────────────────────────────────────────────────────

/// Deserialize `<md:IDPSSODescriptor>` in one fused child pass that handles
/// `RoleDescriptorBase`, `SSODescriptorBase`, and IdP-specific children together
/// so each child node is visited at most once.
fn deserialize_idp_sso_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<IdpSsoDescriptorRef<'a>, XmlError> {
    let base = parse_role_descriptor_attrs(doc, node)?;
    let want_authn_requests_signed =
        parse_optional_bool_attr(doc, node, "WantAuthnRequestsSigned")?;
    let mut sso_base = SsoDescriptorBaseRef {
        base,
        artifact_resolution_services: Vec::new(),
        single_logout_services: Vec::new(),
        manage_name_id_services: Vec::new(),
        name_id_formats: Vec::new(),
    };
    let mut single_sign_on_services = Vec::new();
    let mut name_id_mapping_services = Vec::new();
    let mut assertion_id_request_services = Vec::new();
    let mut attribute_profiles = Vec::new();
    let mut attributes = Vec::new();

    for child in doc.children_iter(node) {
        let Some((cns, local)) = ns.classify(doc, child) else {
            continue;
        };
        match cns {
            MdNs::Md => {
                if handle_sso_base_child(doc, child, local, ns, &mut sso_base)? {
                    continue;
                }
                match local {
                    "SingleSignOnService" => {
                        single_sign_on_services.push(deserialize_endpoint_ref(doc, child)?);
                    }
                    "NameIDMappingService" => {
                        name_id_mapping_services.push(deserialize_endpoint_ref(doc, child)?);
                    }
                    "AssertionIDRequestService" => {
                        assertion_id_request_services.push(deserialize_endpoint_ref(doc, child)?);
                    }
                    "AttributeProfile" => {
                        attribute_profiles.push(doc.element_text(child).unwrap_or(""));
                    }
                    _ => {}
                }
            }
            MdNs::Saml if local == "Attribute" => {
                attributes.push(AttributeRef::from_xml(doc, child)?);
            }
            _ => {}
        }
    }

    Ok(IdpSsoDescriptorRef {
        sso_base,
        want_authn_requests_signed,
        single_sign_on_services,
        name_id_mapping_services,
        assertion_id_request_services,
        attribute_profiles,
        attributes,
    })
}

impl<'a> SamlDeserialize<'a> for IdpSsoDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "IDPSSODescriptor")?;
        deserialize_idp_sso_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}

// ── RequestedAttribute ─────────────────────────────────────────────────────

/// Deserialize `<md:RequestedAttribute>`, delegating shared attribute parsing
/// while reading the metadata-specific `isRequired` flag without view-cache
/// materialization.
fn deserialize_requested_attribute_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<RequestedAttributeRef<'a>, XmlError> {
    let name = required_attribute(doc, node, "Name")?;
    let name_format = optional_attribute(doc, node, "NameFormat");
    let friendly_name = optional_attribute(doc, node, "FriendlyName");
    let is_required = parse_optional_bool_attr(doc, node, "isRequired")?;

    let mut values = Vec::new();
    if doc.first_content_child(node).is_some() {
        for child in doc.children_iter(node) {
            if matches!(
                ns.classify(doc, child),
                Some((MdNs::Saml, "AttributeValue"))
            ) {
                values.push(AttributeValueRef::from_xml(doc, child)?);
            }
        }
    }

    Ok(RequestedAttributeRef {
        attribute: AttributeRef {
            name,
            name_format,
            friendly_name,
            values,
        },
        is_required,
    })
}

// ── AttributeConsumingService ──────────────────────────────────────────────

/// Deserialize `<md:AttributeConsumingService>` in a single pass over its
/// localized names, descriptions, and requested attributes.
fn deserialize_attribute_consuming_service_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<AttributeConsumingServiceRef<'a>, XmlError> {
    let index =
        parse_optional_u16_attr(doc, node, "index")?.ok_or_else(|| XmlError::MissingAttribute {
            element: "AttributeConsumingService".to_string(),
            attribute: "index".to_string(),
        })?;
    let is_default = parse_optional_bool_attr(doc, node, "isDefault")?;

    let mut service_names = Vec::new();
    let mut service_descriptions = Vec::new();
    let mut requested_attributes = Vec::new();

    for child in doc.children_iter(node) {
        let Some((MdNs::Md, local)) = ns.classify(doc, child) else {
            continue;
        };
        match local {
            "ServiceName" => {
                service_names.push(deserialize_localized_name_ref(doc, child)?);
            }
            "ServiceDescription" => {
                service_descriptions.push(deserialize_localized_name_ref(doc, child)?);
            }
            "RequestedAttribute" => {
                requested_attributes.push(deserialize_requested_attribute_ref(doc, child, ns)?);
            }
            _ => {}
        }
    }

    Ok(AttributeConsumingServiceRef {
        index,
        is_default,
        service_names,
        service_descriptions,
        requested_attributes,
    })
}

// ── SpSsoDescriptor ────────────────────────────────────────────────────────

/// Deserialize `<md:SPSSODescriptor>` in one fused child pass covering
/// `RoleDescriptorBase`, `SSODescriptorBase`, ACS endpoints, and
/// `AttributeConsumingService` entries.
fn deserialize_sp_sso_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<SpSsoDescriptorRef<'a>, XmlError> {
    let base = parse_role_descriptor_attrs(doc, node)?;
    let authn_requests_signed = parse_optional_bool_attr(doc, node, "AuthnRequestsSigned")?;
    let want_assertions_signed = parse_optional_bool_attr(doc, node, "WantAssertionsSigned")?;
    let mut sso_base = SsoDescriptorBaseRef {
        base,
        artifact_resolution_services: Vec::new(),
        single_logout_services: Vec::new(),
        manage_name_id_services: Vec::new(),
        name_id_formats: Vec::new(),
    };
    let mut assertion_consumer_services = Vec::new();
    let mut attribute_consuming_services = Vec::new();

    for child in doc.children_iter(node) {
        let Some((MdNs::Md, local)) = ns.classify(doc, child) else {
            continue;
        };
        if handle_sso_base_child(doc, child, local, ns, &mut sso_base)? {
            continue;
        }
        match local {
            "AssertionConsumerService" => {
                assertion_consumer_services.push(deserialize_indexed_endpoint_ref(doc, child)?);
            }
            "AttributeConsumingService" => {
                attribute_consuming_services
                    .push(deserialize_attribute_consuming_service_ref(doc, child, ns)?);
            }
            _ => {}
        }
    }

    Ok(SpSsoDescriptorRef {
        sso_base,
        authn_requests_signed,
        want_assertions_signed,
        assertion_consumer_services,
        attribute_consuming_services,
    })
}

impl<'a> SamlDeserialize<'a> for SpSsoDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "SPSSODescriptor")?;
        deserialize_sp_sso_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}

// ── AuthnAuthorityDescriptor ───────────────────────────────────────────────

/// Deserialize `<md:AuthnAuthorityDescriptor>` in one fused child pass
/// combining base role fields with `AuthnQueryService`, `AssertionIDRequestService`,
/// and `NameIDFormat` children.
fn deserialize_authn_authority_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<AuthnAuthorityDescriptorRef<'a>, XmlError> {
    let mut base = parse_role_descriptor_attrs(doc, node)?;
    let mut authn_query_services = Vec::new();
    let mut assertion_id_request_services = Vec::new();
    let mut name_id_formats = Vec::new();

    for child in doc.children_iter(node) {
        let Some((MdNs::Md, local)) = ns.classify(doc, child) else {
            continue;
        };
        if handle_role_base_child(doc, child, local, ns, &mut base)? {
            continue;
        }
        match local {
            "AuthnQueryService" => authn_query_services.push(deserialize_endpoint_ref(doc, child)?),
            "AssertionIDRequestService" => {
                assertion_id_request_services.push(deserialize_endpoint_ref(doc, child)?);
            }
            "NameIDFormat" => name_id_formats.push(doc.element_text(child).unwrap_or("")),
            _ => {}
        }
    }

    Ok(AuthnAuthorityDescriptorRef {
        base,
        authn_query_services,
        assertion_id_request_services,
        name_id_formats,
    })
}

impl<'a> SamlDeserialize<'a> for AuthnAuthorityDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "AuthnAuthorityDescriptor")?;
        deserialize_authn_authority_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}

// ── PdpDescriptor ──────────────────────────────────────────────────────────

/// Deserialize `<md:PDPDescriptor>` in one fused child pass combining base
/// role fields with `AuthzService`, `AssertionIDRequestService`, and
/// `NameIDFormat` children.
fn deserialize_pdp_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<PdpDescriptorRef<'a>, XmlError> {
    let mut base = parse_role_descriptor_attrs(doc, node)?;
    let mut authz_services = Vec::new();
    let mut assertion_id_request_services = Vec::new();
    let mut name_id_formats = Vec::new();

    for child in doc.children_iter(node) {
        let Some((MdNs::Md, local)) = ns.classify(doc, child) else {
            continue;
        };
        if handle_role_base_child(doc, child, local, ns, &mut base)? {
            continue;
        }
        match local {
            "AuthzService" => authz_services.push(deserialize_endpoint_ref(doc, child)?),
            "AssertionIDRequestService" => {
                assertion_id_request_services.push(deserialize_endpoint_ref(doc, child)?);
            }
            "NameIDFormat" => name_id_formats.push(doc.element_text(child).unwrap_or("")),
            _ => {}
        }
    }

    Ok(PdpDescriptorRef {
        base,
        authz_services,
        assertion_id_request_services,
        name_id_formats,
    })
}

impl<'a> SamlDeserialize<'a> for PdpDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "PDPDescriptor")?;
        deserialize_pdp_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}

// ── AttributeAuthorityDescriptor ───────────────────────────────────────────

/// Deserialize `<md:AttributeAuthorityDescriptor>` in one fused child pass
/// combining base role fields with `AttributeService`,
/// `AssertionIDRequestService`, `NameIDFormat`, `AttributeProfile`, and
/// `Attribute` children.
fn deserialize_attribute_authority_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<AttributeAuthorityDescriptorRef<'a>, XmlError> {
    let mut base = parse_role_descriptor_attrs(doc, node)?;
    let mut attribute_services = Vec::new();
    let mut assertion_id_request_services = Vec::new();
    let mut name_id_formats = Vec::new();
    let mut attribute_profiles = Vec::new();
    let mut attributes = Vec::new();

    for child in doc.children_iter(node) {
        let Some((cns, local)) = ns.classify(doc, child) else {
            continue;
        };
        match cns {
            MdNs::Md => {
                if handle_role_base_child(doc, child, local, ns, &mut base)? {
                    continue;
                }
                match local {
                    "AttributeService" => {
                        attribute_services.push(deserialize_endpoint_ref(doc, child)?);
                    }
                    "AssertionIDRequestService" => {
                        assertion_id_request_services.push(deserialize_endpoint_ref(doc, child)?);
                    }
                    "NameIDFormat" => name_id_formats.push(doc.element_text(child).unwrap_or("")),
                    "AttributeProfile" => {
                        attribute_profiles.push(doc.element_text(child).unwrap_or(""));
                    }
                    _ => {}
                }
            }
            MdNs::Saml if local == "Attribute" => {
                attributes.push(AttributeRef::from_xml(doc, child)?);
            }
            _ => {}
        }
    }

    Ok(AttributeAuthorityDescriptorRef {
        base,
        attribute_services,
        assertion_id_request_services,
        name_id_formats,
        attribute_profiles,
        attributes,
    })
}

impl<'a> SamlDeserialize<'a> for AttributeAuthorityDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "AttributeAuthorityDescriptor")?;
        deserialize_attribute_authority_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}

// ── AffiliationDescriptor ──────────────────────────────────────────────────

/// Deserialize `<md:AffiliationDescriptor>` in a single pass over its
/// `AffiliateMember` and `KeyDescriptor` children.
fn deserialize_affiliation_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<AffiliationDescriptorRef<'a>, XmlError> {
    let affiliation_owner_id = required_attribute(doc, node, "affiliationOwnerID")?;
    let id = optional_attribute(doc, node, "ID");
    let valid_until = parse_optional_datetime_attr(doc, node, "validUntil")?;
    let cache_duration = optional_attribute(doc, node, "cacheDuration");

    let mut has_signature = false;
    let mut extensions = None;
    let mut affiliate_members = Vec::new();
    let mut key_descriptors = Vec::new();

    for child in doc.children_iter(node) {
        let Some((cns, local)) = ns.classify(doc, child) else {
            continue;
        };
        match (cns, local) {
            (MdNs::Dsig, "Signature") => has_signature = true,
            (MdNs::Md, "Extensions") if extensions.is_none() => {
                extensions = Some(deserialize_extensions_ref(doc, child)?);
            }
            (MdNs::Md, "AffiliateMember") => {
                affiliate_members.push(doc.element_text(child).unwrap_or(""));
            }
            (MdNs::Md, "KeyDescriptor") => {
                key_descriptors.push(deserialize_key_descriptor_ref(doc, child, ns)?);
            }
            _ => {}
        }
    }

    Ok(AffiliationDescriptorRef {
        affiliation_owner_id,
        id,
        valid_until,
        cache_duration,
        has_signature,
        extensions,
        affiliate_members,
        key_descriptors,
    })
}

impl<'a> SamlDeserialize<'a> for AffiliationDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "AffiliationDescriptor")?;
        deserialize_affiliation_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}

// ── EntityDescriptor ───────────────────────────────────────────────────────

/// Deserialize `<md:EntityDescriptor>` in a single child pass using
/// pre-resolved `MdNsIds`.
///
/// Why this is a dedicated internal helper taking `MdNsIds`: when called from
/// `EntitiesDescriptorRef` over a 10,000-entity federation aggregate (eduGAIN),
/// passing the already-resolved 12-bit namespace IDs avoids re-resolving four
/// namespace URIs for every entity.
fn deserialize_entity_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<EntityDescriptorRef<'a>, XmlError> {
    let entity_id = required_attribute(doc, node, "entityID")?;
    let id = optional_attribute(doc, node, "ID");
    let valid_until = parse_optional_datetime_attr(doc, node, "validUntil")?;
    let cache_duration = optional_attribute(doc, node, "cacheDuration");

    let mut has_signature = false;
    let mut extensions = None;
    let mut affiliation = None;
    let mut idp_sso = Vec::new();
    let mut sp_sso = Vec::new();
    let mut authn_authority = Vec::new();
    let mut attr_authority = Vec::new();
    let mut pdp = Vec::new();
    let mut organization = None;
    let mut contact_persons = Vec::new();
    let mut additional_metadata_locations = Vec::new();

    for child in doc.children_iter(node) {
        let Some((cns, local)) = ns.classify(doc, child) else {
            continue;
        };
        match (cns, local) {
            (MdNs::Dsig, "Signature") => has_signature = true,
            (MdNs::Md, "Extensions") if extensions.is_none() => {
                extensions = Some(deserialize_extensions_ref(doc, child)?);
            }
            (MdNs::Md, "AffiliationDescriptor") if affiliation.is_none() => {
                affiliation = Some(deserialize_affiliation_descriptor_ref(doc, child, ns)?);
            }
            (MdNs::Md, "IDPSSODescriptor") if affiliation.is_none() => {
                idp_sso.push(deserialize_idp_sso_descriptor_ref(doc, child, ns)?);
            }
            (MdNs::Md, "SPSSODescriptor") if affiliation.is_none() => {
                sp_sso.push(deserialize_sp_sso_descriptor_ref(doc, child, ns)?);
            }
            (MdNs::Md, "AuthnAuthorityDescriptor") if affiliation.is_none() => {
                authn_authority.push(deserialize_authn_authority_descriptor_ref(doc, child, ns)?);
            }
            (MdNs::Md, "AttributeAuthorityDescriptor") if affiliation.is_none() => {
                attr_authority.push(deserialize_attribute_authority_descriptor_ref(
                    doc, child, ns,
                )?);
            }
            (MdNs::Md, "PDPDescriptor") if affiliation.is_none() => {
                pdp.push(deserialize_pdp_descriptor_ref(doc, child, ns)?);
            }
            (MdNs::Md, "Organization") if organization.is_none() => {
                organization = Some(deserialize_organization_ref(doc, child, ns)?);
            }
            (MdNs::Md, "ContactPerson") => {
                contact_persons.push(deserialize_contact_person_ref(doc, child, ns)?);
            }
            (MdNs::Md, "AdditionalMetadataLocation") => {
                additional_metadata_locations
                    .push(deserialize_additional_metadata_location_ref(doc, child)?);
            }
            _ => {}
        }
    }

    let roles = match affiliation {
        Some(aff) => EntityRolesRef::Affiliation(aff),
        None => EntityRolesRef::Roles {
            idp_sso,
            sp_sso,
            authn_authority,
            attr_authority,
            pdp,
        },
    };

    Ok(EntityDescriptorRef {
        entity_id,
        id,
        valid_until,
        cache_duration,
        has_signature,
        extensions,
        roles,
        organization,
        contact_persons,
        additional_metadata_locations,
    })
}

impl<'a> SamlDeserialize<'a> for EntityDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "EntityDescriptor")?;
        deserialize_entity_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}

// ── EntitiesDescriptor ─────────────────────────────────────────────────────

/// Deserialize `<md:EntitiesDescriptor>` recursively while propagating the
/// root document's pre-resolved `MdNsIds` to all nested aggregates and entities.
fn deserialize_entities_descriptor_ref<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    ns: MdNsIds,
) -> Result<EntitiesDescriptorRef<'a>, XmlError> {
    let id = optional_attribute(doc, node, "ID");
    let valid_until = parse_optional_datetime_attr(doc, node, "validUntil")?;
    let cache_duration = optional_attribute(doc, node, "cacheDuration");
    let name = optional_attribute(doc, node, "Name");

    let mut has_signature = false;
    let mut extensions = None;
    let mut children = Vec::new();

    for child in doc.children_iter(node) {
        let Some((cns, local)) = ns.classify(doc, child) else {
            continue;
        };
        match (cns, local) {
            (MdNs::Dsig, "Signature") => has_signature = true,
            (MdNs::Md, "Extensions") if extensions.is_none() => {
                extensions = Some(deserialize_extensions_ref(doc, child)?);
            }
            (MdNs::Md, "EntityDescriptor") => {
                let ed = deserialize_entity_descriptor_ref(doc, child, ns)?;
                children.push(MetadataChildRef::Entity(Box::new(ed)));
            }
            (MdNs::Md, "EntitiesDescriptor") => {
                let es = deserialize_entities_descriptor_ref(doc, child, ns)?;
                children.push(MetadataChildRef::Entities(es));
            }
            _ => {}
        }
    }

    Ok(EntitiesDescriptorRef {
        id,
        valid_until,
        cache_duration,
        name,
        has_signature,
        extensions,
        children,
    })
}

impl<'a> SamlDeserialize<'a> for EntitiesDescriptorRef<'a> {
    fn from_xml(doc: &'a Document<'a>, node: NodeId) -> Result<Self, XmlError> {
        verify_element(doc, node, SAML_METADATA_NS, "EntitiesDescriptor")?;
        deserialize_entities_descriptor_ref(doc, node, MdNsIds::resolve(doc))
    }
}
