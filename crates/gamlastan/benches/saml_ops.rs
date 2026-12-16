//! Dependency-free, process-oriented benchmark harness for SAML serialization,
//! signing, metadata parsing/extraction/verification, and bindings.
//!
//! Why this is a standalone `harness = false` binary rather than Criterion:
//! measuring one phase per process isolates allocator/RSS high-water marks,
//! avoids pulling benchmark-only crates into the lockfile, and allows paired
//! A/B runs of untouched baseline vs. candidate binaries against identical
//! inputs (matching `saml_pipeline` and `uppsala`/`bergshamra`).
//!
//! Run `--self-test` for smoke checks (also suitable for CI), or pass
//! `PHASE [FILE] ITERATIONS` to measure one workload per process.

use std::error::Error;
use std::fmt::Write as _;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use base64::Engine;
use gamlastan::bindings::deflate::{deflate_compress, deflate_decompress};
use gamlastan::bindings::encoding::{base64_decode, base64_encode, url_decode, url_encode};
use gamlastan::bindings::soap::{soap_envelope_unwrap, soap_envelope_wrap};
use gamlastan::core::assertion::attribute::{Attribute, AttributeStatement, AttributeValue};
use gamlastan::core::assertion::issuer::Issuer;
use gamlastan::core::assertion::name_id::NameId;
use gamlastan::core::assertion::subject::Subject;
use gamlastan::core::assertion::types::Assertion;
use gamlastan::core::identifiers::SamlVersion;
use gamlastan::core::protocol::response::{Response, ResponseBase};
use gamlastan::core::protocol::status::{Status, StatusCode};
use gamlastan::crypto::keys::loader;
use gamlastan::crypto::{KeyUsage, KeysManager, SamlSigner, SamlVerifier};
use gamlastan::metadata::EntitiesDescriptorRef;
use gamlastan::profiles::sso::idp::{sign_response_xml, signature_template};
use gamlastan::xml::{parse_saml, parse_secure_metadata, SamlSerialize};
use jiff::Timestamp;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Test-only RSA-2048 certificate/key pair reused from integration fixtures so
/// benchmark runs require no runtime key generation and stay deterministic.
const CERT: &str = include_str!("../tests/fixtures/enc-cert.pem");
const KEY: &str = include_str!("../tests/fixtures/enc-key.pem");

/// Strip PEM armor and whitespace from the fixture certificate so the base64
/// DER body can be embedded directly in `<ds:X509Certificate>` templates.
fn cert_body() -> String {
    CERT.lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect()
}

/// Build a reusable [`SamlSigner`] backed by the static test key outside the
/// timed loop so measurements isolate per-message signing rather than key load.
fn signer() -> Result<SamlSigner> {
    let mut key = loader::load_pem_auto(KEY.as_bytes(), None)?;
    key.usage = KeyUsage::Sign;
    let mut keys = KeysManager::new();
    keys.add_key(key);
    Ok(SamlSigner::new(keys))
}

/// Build a reusable [`SamlVerifier`] trusting the static test certificate.
///
/// Only X.509 time checks are disabled so the static fixture certificate never
/// expires; all SAML algorithm, transform, E91, and XSW guards stay enabled.
fn verifier() -> Result<SamlVerifier> {
    let mut key = loader::load_pem_auto(CERT.as_bytes(), None)?;
    key.usage = KeyUsage::Verify;
    let mut keys = KeysManager::new();
    keys.add_key(key);
    keys.add_trusted_cert(base64::engine::general_purpose::STANDARD.decode(cert_body())?);
    let mut verifier = SamlVerifier::new(keys);
    verifier.set_skip_time_checks(true);
    Ok(verifier)
}

/// Construct a deterministic SAML `Response` carrying `num_attributes` string
/// attributes so serialization and signing benchmarks scale predictably from
/// small login responses (4 attrs) to large attribute payloads (256 attrs).
fn build_response(num_attributes: usize) -> Response {
    let ts: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let mut attributes = Vec::with_capacity(num_attributes);
    for i in 0..num_attributes {
        attributes.push(Attribute {
            name: format!("urn:example:attribute:{i}"),
            name_format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri".to_string()),
            friendly_name: Some(format!("attr{i}")),
            values: vec![AttributeValue::String(format!(
                "benchmark-value-{i:04}-abcdefghijklmnopqrstuvwxyz0123456789"
            ))],
        });
    }
    Response {
        base: ResponseBase {
            id: "_response".to_string(),
            version: SamlVersion::V2_0,
            issue_instant: ts,
            destination: Some("https://sp.example.test/acs".to_string()),
            consent: None,
            issuer: Some(Issuer::entity("https://idp.example.test")),
            has_signature: false,
            in_response_to: Some("_request".to_string()),
            status: Status {
                status_code: StatusCode {
                    value: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
                    sub_status: None,
                },
                status_message: None,
                status_detail: None,
            },
        },
        assertions: vec![Assertion {
            id: "_assertion".to_string(),
            issue_instant: ts,
            version: SamlVersion::V2_0,
            issuer: Issuer::entity("https://idp.example.test"),
            has_signature: false,
            subject: Some(Subject {
                name_id: Some(
                    gamlastan::core::assertion::name_id::NameIdOrEncryptedId::NameId(NameId {
                        value: "benchmark-user".to_string(),
                        format: Some(
                            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient".to_string(),
                        ),
                        name_qualifier: None,
                        sp_name_qualifier: None,
                        sp_provided_id: None,
                    }),
                ),
                subject_confirmations: vec![],
            }),
            conditions: None,
            advice: None,
            authn_statements: vec![],
            authz_decision_statements: vec![],
            attribute_statements: vec![AttributeStatement { attributes }],
        }],
        encrypted_assertions: vec![],
    }
}

/// Generate a synthetic SAML metadata aggregate with `entities`
/// `EntityDescriptor` elements (alternating IdPs and SPs with certificates,
/// endpoints, organizations, and contacts).
///
/// Why this includes a structural provenance comment: real federation feeds
/// routinely include comments between descriptors, so keeping one here exercises
/// `parse_secure_metadata`'s split-text check and `verify_enveloped`'s DOM
/// fallback alongside comment-free real feeds (tested via `file-verify-metadata`).
fn build_metadata_aggregate(entities: usize) -> String {
    let cert = cert_body();
    let mut xml = String::with_capacity(entities * 1800 + 512);
    xml.push_str(
        r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_aggregate" Name="urn:example:federation" validUntil="2030-01-01T00:00:00Z" cacheDuration="PT6H">"#,
    );
    xml.push_str("<!-- synthetic federation provenance banner -->");
    for i in 0..entities {
        let _ = write!(
            xml,
            r#"<md:EntityDescriptor entityID="https://entity-{i:05}.example.org/saml" validUntil="2030-01-01T00:00:00Z">"#,
        );
        if i % 2 == 0 {
            let _ = write!(
                xml,
                r#"<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://entity-{i:05}.example.org/sso/redirect"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://entity-{i:05}.example.org/sso/post"/></md:IDPSSODescriptor>"#,
            );
        } else {
            let _ = write!(
                xml,
                r#"<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://entity-{i:05}.example.org/acs" index="0" isDefault="true"/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="https://entity-{i:05}.example.org/acs/art" index="1"/></md:SPSSODescriptor>"#,
            );
        }
        let _ = write!(
            xml,
            r#"<md:Organization><md:OrganizationName xml:lang="en">Example Org {i}</md:OrganizationName><md:OrganizationDisplayName xml:lang="en">Example Organization {i}</md:OrganizationDisplayName><md:OrganizationURL xml:lang="en">https://entity-{i:05}.example.org</md:OrganizationURL></md:Organization><md:ContactPerson contactType="technical"><md:GivenName>Admin</md:GivenName><md:SurName>User{i}</md:SurName><md:EmailAddress>mailto:admin-{i}@example.org</md:EmailAddress></md:ContactPerson></md:EntityDescriptor>"#,
        );
    }
    xml.push_str("</md:EntitiesDescriptor>");
    xml
}

/// Return the byte offset immediately after the closing `>` of the XML start
/// tag beginning at `tag_start`, ignoring literal `>` characters inside single-
/// or double-quoted attribute values.
///
/// Why not `xml[tag_start..].find('>')`: XML 1.0 allows an unescaped `>` inside
/// quoted attribute values (for example `Name="Research > Education"` on a
/// federation `EntitiesDescriptor`), so a naive search splices `<ds:Signature>`
/// into the middle of the attribute value and produces malformed XML.
fn find_start_tag_end(xml: &str, tag_start: usize) -> Result<usize> {
    let bytes = xml.as_bytes();
    let mut i = tag_start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => {
                    // Reject self-closing root tags (`<root/>`) because an
                    // enveloped signature cannot be spliced after `/>`.
                    if i > tag_start && bytes[i - 1] == b'/' {
                        return Err("cannot splice signature into self-closing root tag".into());
                    }
                    return Ok(i + 1);
                }
                _ => {}
            },
        }
        i += 1;
    }
    Err("unterminated root tag".into())
}

/// Splice a root-level enveloped `<ds:Signature>` template as the first child
/// of `<md:EntitiesDescriptor>` (per SAML Metadata schema order) and sign it.
fn sign_aggregate(xml: &str, signer: &SamlSigner, cert_b64: &str) -> Result<String> {
    let root_end = find_start_tag_end(xml, 0)?;
    let template = signature_template(
        "_aggregate",
        cert_b64,
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    );
    let mut with_sig = String::with_capacity(xml.len() + template.len());
    with_sig.push_str(&xml[..root_end]);
    with_sig.push_str(&template);
    with_sig.push_str(&xml[root_end..]);
    Ok(signer.sign_enveloped(&with_sig)?)
}

/// Emit a machine-readable two-line CSV record (`header` + `row`) so external
/// comparison scripts can aggregate paired A/B runs without custom parsers.
fn report(phase: &str, bytes: usize, iterations: usize, warmup: usize, elapsed_ns: u128) {
    println!("phase,bytes,iterations,warmup,elapsed_ns,ns_per_op");
    println!(
        "{phase},{bytes},{iterations},{warmup},{elapsed_ns},{:.1}",
        elapsed_ns as f64 / iterations as f64
    );
}

/// Run one self-contained synthetic workload (`serialize-*`, `sign-*`,
/// `metadata-*`, or `bindings`).
///
/// Each phase validates correctness during warmup (verifying signatures,
/// checking entity counts, and confirming binding round-trips) so a broken
/// optimization can never silently report a fast timing.
fn measure_builtin(phase: &str, iterations: usize) -> Result<()> {
    if iterations == 0 {
        return Err("iterations must be > 0".into());
    }
    let cert_b64 = cert_body();
    let s = signer()?;
    let v = verifier()?;

    match phase {
        "serialize-small" => {
            let resp = build_response(4);
            let warmup = 10;
            let mut bytes = 0;
            for _ in 0..warmup {
                bytes = black_box(resp.to_xml_string()?).len();
            }
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(resp.to_xml_string()?);
            }
            report(phase, bytes, iterations, warmup, start.elapsed().as_nanos());
        }
        "serialize-large" => {
            let resp = build_response(256);
            let warmup = 10;
            let mut bytes = 0;
            for _ in 0..warmup {
                bytes = black_box(resp.to_xml_string()?).len();
            }
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(resp.to_xml_string()?);
            }
            report(phase, bytes, iterations, warmup, start.elapsed().as_nanos());
        }
        "sign-small" => {
            let xml = build_response(4).to_xml_string()?;
            let warmup = 5;
            for _ in 0..warmup {
                let signed = sign_response_xml(
                    &xml,
                    &s,
                    &cert_b64,
                    "_response",
                    Some("_assertion"),
                    false,
                    true,
                )?;
                assert!(v.verify_enveloped(&signed)?.is_valid());
            }
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(sign_response_xml(
                    black_box(&xml),
                    &s,
                    &cert_b64,
                    "_response",
                    Some("_assertion"),
                    false,
                    true,
                )?);
            }
            report(
                phase,
                xml.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "sign-large" => {
            let xml = build_response(256).to_xml_string()?;
            let warmup = 5;
            for _ in 0..warmup {
                let signed = sign_response_xml(
                    &xml,
                    &s,
                    &cert_b64,
                    "_response",
                    Some("_assertion"),
                    true,
                    true,
                )?;
                let results = v.verify_all_enveloped(&signed)?;
                assert_eq!(results.len(), 2);
                assert!(results.iter().all(|r| r.is_valid()));
            }
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(sign_response_xml(
                    black_box(&xml),
                    &s,
                    &cert_b64,
                    "_response",
                    Some("_assertion"),
                    true,
                    true,
                )?);
            }
            report(
                phase,
                xml.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "metadata-parse" => {
            let agg = build_metadata_aggregate(500);
            let warmup = 3;
            for _ in 0..warmup {
                black_box(parse_secure_metadata(&agg)?);
            }
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(parse_secure_metadata(black_box(&agg))?);
            }
            report(
                phase,
                agg.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "metadata-extract" => {
            let agg = build_metadata_aggregate(500);
            let warmup = 3;
            for _ in 0..warmup {
                let doc = parse_secure_metadata(&agg)?;
                let es: EntitiesDescriptorRef<'_> = parse_saml(&doc)?;
                assert_eq!(es.children.len(), 500);
                black_box(es);
            }
            let start = Instant::now();
            for _ in 0..iterations {
                let doc = parse_secure_metadata(black_box(&agg))?;
                let es: EntitiesDescriptorRef<'_> = parse_saml(&doc)?;
                black_box(es);
            }
            report(
                phase,
                agg.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "metadata-sign" => {
            let agg = build_metadata_aggregate(500);
            let warmup = 2;
            for _ in 0..warmup {
                let signed = sign_aggregate(&agg, &s, &cert_b64)?;
                assert!(v.verify_enveloped(&signed)?.is_valid());
            }
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(sign_aggregate(black_box(&agg), &s, &cert_b64)?);
            }
            report(
                phase,
                agg.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "metadata-verify" => {
            let agg = build_metadata_aggregate(500);
            let signed = sign_aggregate(&agg, &s, &cert_b64)?;
            let warmup = 2;
            for _ in 0..warmup {
                assert!(v.verify_enveloped(&signed)?.is_valid());
            }
            let start = Instant::now();
            for _ in 0..iterations {
                let res = v.verify_enveloped(black_box(&signed))?;
                assert!(res.is_valid());
                black_box(res);
            }
            report(
                phase,
                signed.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "bindings" => {
            let xml = build_response(32).to_xml_string()?;
            let b64 = base64_encode(xml.as_bytes());
            let deflated = deflate_compress(xml.as_bytes())?;
            let url_enc = url_encode(&b64);
            let soap = soap_envelope_wrap(&xml, None);
            let warmup = 10;
            for _ in 0..warmup {
                assert_eq!(base64_decode(&b64)?, xml.as_bytes());
                assert_eq!(deflate_decompress(&deflated)?, xml.as_bytes());
                assert_eq!(url_decode(&url_enc)?, b64);
                assert!(!soap_envelope_unwrap(soap.as_bytes())?.body_xml.is_empty());
            }
            let start = Instant::now();
            for _ in 0..iterations {
                let d1 = base64_decode(black_box(&b64))?;
                let c1 = deflate_compress(black_box(xml.as_bytes()))?;
                let d2 = deflate_decompress(black_box(&c1))?;
                let e1 = url_encode(black_box(&b64));
                let d3 = url_decode(black_box(&e1))?;
                let u1 = soap_envelope_unwrap(black_box(soap.as_bytes()))?;
                black_box((d1, d2, d3, u1));
            }
            report(
                phase,
                xml.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        _ => {
            return Err(format!("unknown builtin phase: {phase}").into());
        }
    }
    Ok(())
}

/// Measure metadata parsing, full extraction, or enveloped signature
/// verification against an external federation XML file (for example a 95 MB
/// eduGAIN aggregate). File I/O and fixture re-signing happen outside the timer.
fn measure_file(phase: &str, path: &Path, iterations: usize) -> Result<()> {
    if iterations == 0 {
        return Err("iterations must be > 0".into());
    }
    let xml = std::fs::read_to_string(path)?;
    let cert_b64 = cert_body();
    let s = signer()?;
    let v = verifier()?;

    match phase {
        "file-parse-metadata" => {
            let warmup = 1;
            for _ in 0..warmup {
                black_box(parse_secure_metadata(&xml)?);
            }
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(parse_secure_metadata(black_box(&xml))?);
            }
            report(
                phase,
                xml.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "file-extract-metadata" => {
            let warmup = 1;
            for _ in 0..warmup {
                let doc = parse_secure_metadata(&xml)?;
                let es: EntitiesDescriptorRef<'_> = parse_saml(&doc)?;
                black_box(es);
            }
            let start = Instant::now();
            for _ in 0..iterations {
                let doc = parse_secure_metadata(black_box(&xml))?;
                let es: EntitiesDescriptorRef<'_> = parse_saml(&doc)?;
                black_box(es);
            }
            report(
                phase,
                xml.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        "file-verify-metadata" => {
            // Re-sign the file with the test key so we measure full enveloped verification
            // regardless of the external file's original certificate or expiry.
            let stripped = strip_root_signature(&xml);
            let signed = sign_file_root(&stripped, &s, &cert_b64)?;
            let warmup = 1;
            for _ in 0..warmup {
                assert!(v.verify_enveloped(&signed)?.is_valid());
            }
            let start = Instant::now();
            for _ in 0..iterations {
                let res = v.verify_enveloped(black_box(&signed))?;
                assert!(res.is_valid());
                black_box(res);
            }
            report(
                phase,
                signed.len(),
                iterations,
                warmup,
                start.elapsed().as_nanos(),
            );
        }
        _ => return Err(format!("unknown file phase: {phase}").into()),
    }
    Ok(())
}

/// Remove an existing root `<ds:Signature>...</ds:Signature>` from an external
/// federation file so [`sign_file_root`] can re-sign the payload with the local
/// static test key for reproducible offline verification benchmarking.
fn strip_root_signature(xml: &str) -> String {
    if let Some(start) = xml.find("<ds:Signature") {
        if let Some(end_rel) = xml[start..].find("</ds:Signature>") {
            let end = start + end_rel + "</ds:Signature>".len();
            let mut out = String::with_capacity(xml.len() - (end - start));
            out.push_str(&xml[..start]);
            out.push_str(&xml[end..]);
            return out;
        }
    }
    xml.to_string()
}

/// Insert a fresh `<ds:Signature>` template as the first child of the root
/// metadata element and sign it with `signer`.
///
/// Uses `URI="#<ID>"` when the root carries an `ID` attribute, or whole-document
/// `URI=""` when an external feed omits `ID`, matching SAML metadata signing
/// practice.
fn sign_file_root(xml: &str, signer: &SamlSigner, cert_b64: &str) -> Result<String> {
    // Locate the root start tag via the parser rather than `xml.find('>')` so
    // an XML declaration (`<?xml ...?>`) or prolog comment is never mistaken
    // for the root element.
    let doc = parse_secure_metadata(xml)?;
    let root = doc.document_element().ok_or("no root element")?;
    let root_id = doc.get_attribute(root, "ID").map(str::to_string);
    let root_start = doc.node_range(root).ok_or("no root range")?.start;
    let tag_end = find_start_tag_end(xml, root_start)?;
    let template = match root_id {
        Some(ref id) => signature_template(
            id,
            cert_b64,
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        ),
        None => {
            let key_info = gamlastan::crypto::build_x509_key_info(&[cert_b64]);
            format!(
                r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>{key_info}</ds:Signature>"##
            )
        }
    };
    let mut with_sig = String::with_capacity(xml.len() + template.len());
    with_sig.push_str(&xml[..tag_end]);
    with_sig.push_str(&template);
    with_sig.push_str(&xml[tag_end..]);
    Ok(signer.sign_enveloped(&with_sig)?)
}

/// Verify that [`sign_file_root`] and [`find_start_tag_end`] skip literal `>`
/// characters inside both double- and single-quoted root attributes rather than
/// splicing `<ds:Signature>` inside the attribute value.
fn test_sign_file_root_quoted_gt_in_attribute() -> Result<()> {
    let s = signer()?;
    let v = verifier()?;
    let cert_b64 = cert_body();

    // Double-quoted attribute containing a legal literal `>`.
    let double_quoted = r#"<?xml version="1.0" encoding="UTF-8"?><md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_gt_dbl" Name="Research > Education"><md:EntityDescriptor entityID="https://sp.example.test/1"/></md:EntitiesDescriptor>"#;
    let signed_dbl = sign_file_root(double_quoted, &s, &cert_b64)?;
    let doc_dbl = parse_secure_metadata(&signed_dbl)?;
    let root_dbl = doc_dbl.document_element().ok_or("missing root")?;
    assert_eq!(
        doc_dbl.get_attribute(root_dbl, "Name"),
        Some("Research > Education")
    );
    assert!(v.verify_enveloped(&signed_dbl)?.is_valid());

    // Single-quoted attribute containing a legal literal `>` (and no ID attr,
    // exercising the empty-URI root-signing branch too).
    let single_quoted = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" Name='A > B'><md:EntityDescriptor entityID="https://sp.example.test/2"/></md:EntitiesDescriptor>"#;
    let signed_sgl = sign_file_root(single_quoted, &s, &cert_b64)?;
    let doc_sgl = parse_secure_metadata(&signed_sgl)?;
    let root_sgl = doc_sgl.document_element().ok_or("missing root")?;
    assert_eq!(doc_sgl.get_attribute(root_sgl, "Name"), Some("A > B"));
    assert!(v.verify_enveloped(&signed_sgl)?.is_valid());

    // Self-closing root tags cannot receive an enveloped child signature.
    assert!(find_start_tag_end("<root a=\"x>y\"/>", 0).is_err());

    Ok(())
}

/// Execute every built-in workload for 1 iteration to verify correctness and
/// keep the benchmark harness continuously exercised by `cargo test --benches`.
fn self_test() -> Result<()> {
    test_sign_file_root_quoted_gt_in_attribute()?;
    for phase in [
        "serialize-small",
        "serialize-large",
        "sign-small",
        "sign-large",
        "metadata-parse",
        "metadata-extract",
        "metadata-sign",
        "metadata-verify",
        "bindings",
    ] {
        measure_builtin(phase, 1)?;
    }
    println!("saml_ops smoke checks passed");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--bench")
        .collect();
    match args.as_slice() {
        [] => self_test(),
        [flag] if flag == "--test" || flag == "--self-test" => self_test(),
        [phase, iterations] => measure_builtin(phase, iterations.parse()?),
        [phase, file, iterations] => measure_file(phase, Path::new(file), iterations.parse()?),
        _ => Err(
            "usage: saml_ops [--self-test | PHASE ITERATIONS | FILE_PHASE FILE ITERATIONS]".into(),
        ),
    }
}
