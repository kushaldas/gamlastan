//! Parse a metadata document, verify its signature, select the requested
//! entity, and enforce the required role.

use std::time::Duration;

use jiff::Timestamp;

use gamlastan::core::namespace::{SAML_METADATA_NS, XMLDSIG_NS};
use gamlastan::crypto::VerifyResult;
use gamlastan::metadata::{EntityDescriptor, EntityDescriptorRef, MetadataError};
use gamlastan::xml::helpers::parse_datetime;
use gamlastan::xml::uppsala::{Document, NodeId};
use gamlastan::xml::{parse_saml, SamlDeserialize, XmlError};

use crate::client::{RequiredRole, Trust};
use crate::error::MdqError;
use crate::transform::parse_xs_duration;

/// Payload size threshold above which `verify_enveloped(xml)` is preferred
/// over `verify_enveloped_document(&doc)`.
///
/// Why 64 KiB: single-entity MDQ responses are typically 2–30 KiB, where
/// verifying the already-parsed compact DOM avoids a second parse. Large
/// federation aggregates (1 MB–95 MB such as eduGAIN) benefit substantially
/// from `bergshamra`'s multi-core streaming C14N + pipelined SHA-256 fast path
/// inside `verify_enveloped(xml)`.
const STREAMING_VERIFY_THRESHOLD_BYTES: usize = 64 * 1024;

/// An entity selected from an aggregate, paired with the cache hints
/// accumulated from the enclosing `EntitiesDescriptor` layers.
type SelectedEntity = (EntityDescriptor, Option<Duration>, Option<Timestamp>);

/// A resolved entity plus the cache hints carried by the document.
pub(crate) struct Resolved {
    pub entity: EntityDescriptor,
    pub cache_duration: Option<Duration>,
    pub valid_until: Option<Timestamp>,
}

/// Parse `xml`, verify (when `trust` has certs), select `requested_entity_id`
/// from an aggregate if needed, enforce `required_role`, and confirm the
/// resolved entity actually matches `requested_entity_id`.
///
/// `allow_unverified` permits a no-cert client to accept metadata that cannot be
/// signature-verified; with it `false`, a no-cert client errors instead.
pub(crate) fn parse_verify_select(
    xml: &str,
    requested_entity_id: &str,
    trust: &Trust,
    required_role: RequiredRole,
    allow_unverified: bool,
    now: Timestamp,
) -> Result<Resolved, MdqError> {
    let doc = gamlastan::xml::parse_secure_metadata(xml)
        .map_err(|e| MdqError::Parse(XmlError::ParseError(e)))?;
    let root = doc.document_element().ok_or(XmlError::EmptyDocument)?;
    let (root_ns, _, root_local) = doc
        .element_qname_parts(root)
        .ok_or(XmlError::NotAnElement)?;

    if root_ns == Some(SAML_METADATA_NS) && root_local == "EntityDescriptor" {
        let ed_ref = parse_saml::<EntityDescriptorRef<'_>>(&doc)?;
        verify_if_configured(
            trust,
            xml,
            &doc,
            ed_ref.has_signature,
            ed_ref.id,
            allow_unverified,
        )?;
        let entity = ed_ref.to_owned();
        finish(entity, requested_entity_id, required_role, None, None, now)
    } else if root_ns == Some(SAML_METADATA_NS) && root_local == "EntitiesDescriptor" {
        // Inspect only the aggregate root's ID and direct `<ds:Signature>`
        // presence before verifying, then walk the compact DOM skeleton to
        // locate `requested_entity_id` and deserialize *only* that single
        // matching `EntityDescriptor` instead of all ~10,000 entities in a
        // federation aggregate like eduGAIN.
        let compact = doc.is_compact();
        let md_ns_id = if compact {
            Some(
                doc.resolve_namespace_id(SAML_METADATA_NS)
                    .ok_or(MdqError::UnexpectedRoot)?,
            )
        } else {
            None
        };
        let has_signature = if compact {
            doc.resolve_namespace_id(XMLDSIG_NS).is_some_and(|dsig_ns| {
                doc.children_iter(root).any(|child| {
                    matches!(
                        doc.element_ns_id_and_local(child),
                        Some((ns, _, "Signature")) if ns == dsig_ns
                    )
                })
            })
        } else {
            doc.children_iter(root).any(|child| {
                matches!(
                    doc.element_qname_parts(child),
                    Some((Some(ns), _, "Signature")) if ns == XMLDSIG_NS
                )
            })
        };
        let root_id = doc.get_attribute(root, "ID");
        verify_if_configured(trust, xml, &doc, has_signature, root_id, allow_unverified)?;
        let (entity, agg_cache_duration, agg_valid_until) =
            select_entity_in_doc(&doc, root, md_ns_id, requested_entity_id, None, None)?
                .ok_or_else(|| MdqError::EntityNotFound(requested_entity_id.to_string()))?;
        finish(
            entity,
            requested_entity_id,
            required_role,
            agg_cache_duration,
            agg_valid_until,
            now,
        )
    } else {
        Err(MdqError::UnexpectedRoot)
    }
}

/// Walk nested `md:EntitiesDescriptor` elements in `doc` using zero-materialization
/// compact-DOM accessors, accumulating inherited `cacheDuration` and `validUntil`
/// hints per SAML Metadata Errata E76, and deserialize only the matching
/// `md:EntityDescriptor`.
///
/// Why this avoids `parse_saml::<EntitiesDescriptorRef>`: full aggregate
/// deserialization allocates borrowed role/endpoint/certificate vectors for
/// every entity in a federation feed (e.g. ~10,000 entities in eduGAIN), even
/// though MDQ only needs one `requested_entity_id`.
fn select_entity_in_doc(
    doc: &Document<'_>,
    entities_node: NodeId,
    md_ns_id: Option<u16>,
    requested_entity_id: &str,
    inherited_cache_duration: Option<Duration>,
    inherited_valid_until: Option<Timestamp>,
) -> Result<Option<SelectedEntity>, MdqError> {
    let node_cache_duration = doc
        .get_attribute(entities_node, "cacheDuration")
        .map(parse_xs_duration)
        .transpose()?;
    let node_valid_until = doc
        .get_attribute(entities_node, "validUntil")
        .map(parse_datetime)
        .transpose()?;
    let aggregate_cache_duration = combine_duration(inherited_cache_duration, node_cache_duration);
    let aggregate_valid_until = combine_valid_until(inherited_valid_until, node_valid_until);

    for child in doc.children_iter(entities_node) {
        let local = match md_ns_id {
            Some(id) => match doc.element_ns_id_and_local(child) {
                Some((ns_id, _, local)) if ns_id == id => local,
                _ => continue,
            },
            None => match doc.element_qname_parts(child) {
                Some((Some(ns), _, local)) if ns == SAML_METADATA_NS => local,
                _ => continue,
            },
        };
        match local {
            "EntityDescriptor" => {
                if doc.get_attribute(child, "entityID") == Some(requested_entity_id) {
                    let ed_ref = EntityDescriptorRef::from_xml(doc, child)?;
                    return Ok(Some((
                        ed_ref.to_owned(),
                        aggregate_cache_duration,
                        aggregate_valid_until,
                    )));
                }
            }
            "EntitiesDescriptor" => {
                if let Some(found) = select_entity_in_doc(
                    doc,
                    child,
                    md_ns_id,
                    requested_entity_id,
                    aggregate_cache_duration,
                    aggregate_valid_until,
                )? {
                    return Ok(Some(found));
                }
            }
            _ => {}
        }
    }

    Ok(None)
}

/// Confirm the resolved entityID matches what was requested, apply role gating,
/// and resolve the effective cache hints.
fn finish(
    entity: EntityDescriptor,
    requested_entity_id: &str,
    required_role: RequiredRole,
    parent_cache_duration: Option<Duration>,
    parent_valid_until: Option<Timestamp>,
    now: Timestamp,
) -> Result<Resolved, MdqError> {
    // The signature only attests that the federation vouches for this document,
    // not that it is the answer to *this* query. Bind request to response so an
    // untrusted MDQ server cannot substitute a different (but validly signed)
    // entity. The aggregate path already selects by entityID; this also guards
    // the single-EntityDescriptor path.
    if entity.entity_id != requested_entity_id {
        return Err(MdqError::EntityIdMismatch {
            requested: requested_entity_id.to_string(),
            returned: entity.entity_id.clone(),
        });
    }
    if !role_ok(&entity, required_role) {
        return Err(MdqError::RoleMissing(required_role));
    }
    let child_cache_duration = entity
        .cache_duration
        .as_deref()
        .map(parse_xs_duration)
        .transpose()?;
    let cache_duration = combine_duration(child_cache_duration, parent_cache_duration);
    let valid_until = combine_valid_until(entity.valid_until, parent_valid_until);
    reject_if_expired(valid_until, now)?;
    Ok(Resolved {
        entity,
        cache_duration,
        valid_until,
    })
}

fn combine_duration(left: Option<Duration>, right: Option<Duration>) -> Option<Duration> {
    match (left, right) {
        (Some(left), Some(right)) => Some(if left <= right { left } else { right }),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}

fn combine_valid_until(left: Option<Timestamp>, right: Option<Timestamp>) -> Option<Timestamp> {
    match (left, right) {
        (Some(left), Some(right)) => Some(if left <= right { left } else { right }),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}

fn reject_if_expired(valid_until: Option<Timestamp>, now: Timestamp) -> Result<(), MdqError> {
    if let Some(valid_until) = valid_until {
        if now >= valid_until {
            return Err(MdqError::Metadata(MetadataError::Expired(
                valid_until.to_string(),
            )));
        }
    }
    Ok(())
}

fn role_ok(entity: &EntityDescriptor, role: RequiredRole) -> bool {
    match role {
        RequiredRole::Any => true,
        RequiredRole::Idp => entity.is_idp(),
        RequiredRole::Sp => entity.is_sp(),
    }
}

/// When trust certs are configured, enforce the signing profile and verify the
/// enveloped signature. With no certs configured, accept the document only if
/// `allow_unverified` is set (the caller warns once); otherwise refuse.
fn verify_if_configured(
    trust: &Trust,
    xml: &str,
    doc: &Document<'_>,
    has_signature: bool,
    signed_id: Option<&str>,
    allow_unverified: bool,
) -> Result<(), MdqError> {
    let Some(verifier) = trust.verifier() else {
        if allow_unverified {
            return Ok(());
        }
        return Err(MdqError::VerificationNotConfigured);
    };
    if !has_signature {
        return Err(MdqError::Unsigned);
    }
    let id = signed_id.ok_or_else(|| {
        MdqError::SignatureInvalid("signed element has no ID attribute".to_string())
    })?;

    // `SamlVerifier` enforces E91 `<ds:Object>` rejection, algorithm policy,
    // and transform policy before any cryptographic check, and the
    // `reference_uri_covers` binding check below cryptographically binds the
    // verified reference to `id` (making a redundant full-document substring
    // scan unnecessary on 95 MB federation aggregates).
    let verify_result = if xml.len() >= STREAMING_VERIFY_THRESHOLD_BYTES {
        verifier.verify_enveloped(xml)
    } else {
        verifier.verify_enveloped_document(doc)
    };
    let references = match verify_result.map_err(|e| MdqError::SignatureInvalid(e.to_string()))? {
        VerifyResult::Valid { references, .. } => references,
        VerifyResult::Invalid { reason } => return Err(MdqError::SignatureInvalid(reason)),
    };

    // Cryptographically bind the signature to the metadata element we parsed and
    // are about to trust. The verifier only proves "some reference in this XML
    // digested correctly"; without checking *which* object that reference
    // covers, a signature over a relocated sibling EntitiesDescriptor would be
    // accepted as protecting the document root the parser actually reads keys
    // and endpoints from (XML Signature Wrapping, CWE-347). Require a verified
    // reference that targets this element's ID, or the document root (empty URI).
    let covered = references
        .iter()
        .any(|reference| reference_uri_covers(&reference.uri, id));
    if !covered {
        return Err(MdqError::SignatureNotBound(id.to_string()));
    }
    Ok(())
}

/// True if a verified XML-DSig reference URI covers the element with `id`.
///
/// A same-document reference is `"#id"`; an empty URI signs the document root,
/// which in MDQ is the EntityDescriptor/EntitiesDescriptor the parser reads. Any
/// other target (a sibling object, an external URI) does not protect the trusted
/// element and must be rejected as XML Signature Wrapping.
///
/// The same rule exists in `gamlastan::profiles::sso::idp` (private there). Unlike
/// `verify_request_signatures`, this path does not itself require every reference
/// digest to be verified locally; it relies on the verifier's default
/// `require_reference_digests`. Both accept an empty URI because the verifier
/// resolves it to the whole document. A shared "reference coverage" API would
/// remove the duplication.
fn reference_uri_covers(uri: &str, id: &str) -> bool {
    uri.is_empty() || uri.strip_prefix('#') == Some(id)
}

#[cfg(test)]
mod tests {
    use super::reference_uri_covers;

    #[test]
    fn reference_covering_root_id_is_accepted() {
        // The legitimate case: the signature references the parsed element's ID.
        assert!(reference_uri_covers("#_entity_1", "_entity_1"));
    }

    #[test]
    fn empty_uri_signs_document_root() {
        assert!(reference_uri_covers("", "_entity_1"));
    }

    #[test]
    fn reference_to_sibling_object_is_rejected() {
        // Finding #1 regression: a valid signature whose reference targets a
        // *different* (relocated/wrapped) object must not be accepted as
        // protecting the trusted element.
        assert!(!reference_uri_covers("#_evil_sibling", "_entity_1"));
    }

    #[test]
    fn external_uri_reference_is_rejected() {
        assert!(!reference_uri_covers(
            "https://attacker.example/signed",
            "_entity_1"
        ));
    }

    #[test]
    fn unprefixed_id_is_rejected() {
        // A bare id without the '#' fragment marker is not a same-document
        // reference to the element.
        assert!(!reference_uri_covers("_entity_1", "_entity_1"));
    }
}
