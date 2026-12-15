//! Public, committed xmlsec corpus fixtures; no sibling repositories or OpenSSL needed.
use base64::Engine;
use gamlastan::bindings::{
    redirect::{redirect_decode, redirect_encode, RedirectEncodeParams},
    traits::HttpRequest,
};
use gamlastan::crypto::{
    keys::loader, AlgorithmPolicy, DigestMethod, KeyUsage, KeysManager, SamlSigner, SamlVerifier,
    SignatureMethod,
};
use gamlastan::profiles::sso::idp::signature_template_with_digest;
use std::{path::PathBuf, sync::Arc, time::Instant};

fn fixture(name: &str, suffix: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/pqc")
            .join(format!("{name}-{suffix}")),
    )
    .unwrap()
}
fn manager(key: bergshamra_keys::Key) -> KeysManager {
    let mut keys = KeysManager::new();
    keys.add_key(key);
    keys
}
fn unsigned(method: SignatureMethod, digest: DigestMethod, cert: &[u8]) -> String {
    let template = signature_template_with_digest(
        "_pqc",
        &base64::engine::general_purpose::STANDARD.encode(cert),
        method.uri(),
        digest.uri(),
    );
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_pqc" entityID="https://pqc.example/entity">{template}<md:Extensions/></md:EntityDescriptor>"#
    )
}
struct Request(String);
impl HttpRequest for Request {
    fn method(&self) -> &str {
        "GET"
    }
    fn url(&self) -> &str {
        &self.0
    }
    fn query_param(&self, name: &str) -> Option<&str> {
        self.0
            .split_once('?')?
            .1
            .split('&')
            .filter_map(|s| s.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
    fn form_param(&self, _: &str) -> Option<&str> {
        None
    }
    fn header(&self, _: &str) -> Option<&str> {
        None
    }
    fn body(&self) -> &[u8] {
        &[]
    }
    fn remote_addr(&self) -> Option<&str> {
        None
    }
}

#[test]
fn all_parameter_sets_and_uri_spellings_sign_and_verify() {
    let methods: Vec<_> = SignatureMethod::all()
        .iter()
        .copied()
        .filter(|m| m.is_post_quantum())
        .collect();
    assert_eq!(methods.len(), 18);
    for (i, method) in methods.into_iter().enumerate() {
        let name = method.uri().split('#').next_back().unwrap();
        let cert = fixture(name, "cert.der");
        let mut key = loader::load_pem_auto(&fixture(name, "key.pem"), None).unwrap();
        key.usage = KeyUsage::Sign;
        key.x509_chain = vec![cert.clone()];
        let signer = SamlSigner::new(manager(key.clone()));
        assert_eq!(
            signer
                .signature_method_uri()
                .unwrap()
                .split('#')
                .next_back()
                .unwrap(),
            name
        );
        assert!(signer
            .signature_method_uri()
            .unwrap()
            .starts_with("http://www.w3.org/"));
        signer.validate_certificate(&cert).unwrap();
        assert!(signer
            .validate_signature_method(SignatureMethod::RsaSha256.uri())
            .is_err());
        let verification_key = loader::load_x509_cert_der(&cert).unwrap();
        let private_der = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/pqc")
            .join(format!("{name}-key.der"));
        assert_eq!(
            loader::load_key_file(&private_der).unwrap().to_spki_der(),
            verification_key.to_spki_der()
        );
        assert!(loader::load_spki_der(&fixture(name, "pubkey.der")[..10]).is_err());
        assert!(loader::load_x509_cert_der(&cert[..10]).is_err());

        assert_eq!(
            verification_key.to_spki_der(),
            loader::load_spki_der(&fixture(name, "pubkey.der"))
                .unwrap()
                .to_spki_der()
        );
        assert_eq!(
            verification_key.to_spki_der(),
            loader::load_x509_cert_pem(&fixture(name, "cert.pem"))
                .unwrap()
                .to_spki_der()
        );
        assert_eq!(
            verification_key.to_spki_der(),
            loader::load_spki_pem(&fixture(name, "pubkey.pem"))
                .unwrap()
                .to_spki_der()
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(fixture(name, "key.p8-der"));
        let wrapped = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let encrypted_pem = format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{wrapped}\n-----END ENCRYPTED PRIVATE KEY-----\n"
        );
        assert_eq!(
            loader::load_pem_auto(encrypted_pem.as_bytes(), Some("secret123"))
                .unwrap()
                .to_spki_der(),
            verification_key.to_spki_der()
        );
        assert!(loader::load_pem_auto(encrypted_pem.as_bytes(), Some("wrong-password")).is_err());
        // Existing PKCS#12 and encrypted PKCS#8 entry points retain PQ identity.
        assert_eq!(
            loader::load_pkcs12(&fixture(name, "key.p12"), "secret123")
                .unwrap()
                .to_spki_der(),
            verification_key.to_spki_der()
        );
        let mut verifier = SamlVerifier::new(manager(verification_key.clone()));
        verifier.set_algorithm_policy(AlgorithmPolicy::post_quantum_only());
        // Rotate digests so both families exercise every SHA-2/SHA-3 choice across aliases.
        let digest = DigestMethod::all()[i % DigestMethod::all().len()];
        let xml = unsigned(method, digest, &cert);
        let start = Instant::now();
        let signed = signer.sign_enveloped(&xml).unwrap();
        let xml_sign_time = start.elapsed();
        assert!(signed.contains(method.uri()));
        assert!(!signed.contains("ContextString"));
        assert!(
            verifier.verify_enveloped(&signed).unwrap().is_valid(),
            "{method:?}"
        );
        assert!(
            !matches!(verifier.verify_enveloped(&signed.replace("https://pqc.example/entity","https://evil.example/entity")),Ok(r) if r.is_valid())
        );
        let default_verifier = SamlVerifier::new(manager(verification_key.clone()));
        assert!(default_verifier.verify_enveloped(&signed).is_err());
        let redirect_start = Instant::now();
        let url = redirect_encode(&RedirectEncodeParams {
            saml_xml: b"<AuthnRequest ID=\"_redirect\"/>",
            is_request: true,
            destination: "https://pqc.example/sso",
            relay_state: None,
            signer: Some((&signer, method.uri())),
        })
        .unwrap();
        let redirect_sign_time = redirect_start.elapsed();
        let decoded = redirect_decode(&Request(url.clone())).unwrap();
        assert_eq!(decoded.sig_alg.as_deref(), Some(method.uri()));
        let input = decoded.signature_input.unwrap();
        let sig = decoded.signature.unwrap();
        assert!(verifier
            .verify_redirect_query(input.as_bytes(), &sig, method.uri())
            .unwrap());
        assert!(!verifier
            .verify_redirect_query(b"tampered", &sig, method.uri())
            .unwrap());
        // The injected signer accepts either alias for the same algorithm.
        let software = kryptering::SoftwareSigner::new(
            match key.data.algorithm() {
                kryptering::KeyAlgorithm::PostQuantum(kryptering::PqAlgorithm::MlDsa(v)) => {
                    kryptering::SignatureAlgorithm::MlDsa(v)
                }
                kryptering::KeyAlgorithm::PostQuantum(kryptering::PqAlgorithm::SlhDsa(v)) => {
                    kryptering::SignatureAlgorithm::SlhDsa(v)
                }
                _ => panic!("expected a PQ signing key"),
            },
            key.to_signing_key().unwrap().unwrap(),
        )
        .unwrap();
        let injected = SamlSigner::with_hsm_signer(KeysManager::new(), Arc::new(software));
        injected.validate_signature_method(method.uri()).unwrap();
        injected.validate_certificate(&cert).unwrap();
        let injected_xml = injected.sign_enveloped(&xml).unwrap();
        assert!(injected_xml.contains(method.uri()));
        assert!(verifier.verify_enveloped(&injected_xml).unwrap().is_valid());
        let injected_signature = injected
            .sign_redirect_query(input.as_bytes(), method.uri())
            .unwrap();
        assert!(verifier
            .verify_redirect_query(input.as_bytes(), &injected_signature, method.uri())
            .unwrap());
        let other = if name == "ml-dsa-44" {
            SignatureMethod::MlDsa65
        } else {
            SignatureMethod::MlDsa44
        };
        assert!(injected.validate_signature_method(other.uri()).is_err());
        let wrong = loader::load_x509_cert_der(&fixture(
            if name == "ml-dsa-44" {
                "ml-dsa-65"
            } else {
                "ml-dsa-44"
            },
            "cert.der",
        ))
        .unwrap();
        for reverse in [false, true] {
            let mut keys = KeysManager::new();
            if reverse {
                keys.add_key(verification_key.clone());
                keys.add_key(wrong.clone());
            } else {
                keys.add_key(wrong.clone());
                keys.add_key(verification_key.clone());
            }
            let mut rollover = SamlVerifier::new(keys);
            rollover.set_algorithm_policy(AlgorithmPolicy::classical_and_post_quantum());
            assert!(rollover
                .verify_redirect_query(input.as_bytes(), &sig, method.uri())
                .unwrap());
        }
        if name == "slh-dsa-sha2-256f" {
            use gamlastan::bindings::{
                post::{post_decode, post_encode},
                soap::{soap_envelope_unwrap, soap_envelope_wrap},
            };
            let html = post_encode(signed.as_bytes(), false, "https://pqc.example/acs", None);
            let encoded = html
                .split("name=\"SAMLResponse\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            struct PostRequest(String);
            impl HttpRequest for PostRequest {
                fn method(&self) -> &str {
                    "POST"
                }
                fn url(&self) -> &str {
                    "https://pqc.example/acs"
                }
                fn query_param(&self, _: &str) -> Option<&str> {
                    None
                }
                fn form_param(&self, name: &str) -> Option<&str> {
                    (name == "SAMLResponse").then_some(self.0.as_str())
                }
                fn header(&self, _: &str) -> Option<&str> {
                    None
                }
                fn body(&self) -> &[u8] {
                    &[]
                }
                fn remote_addr(&self) -> Option<&str> {
                    None
                }
            }
            let decoded = post_decode(&PostRequest(encoded.into())).unwrap();
            assert_eq!(decoded.saml_xml, signed.as_bytes());
            let soap = soap_envelope_wrap(&signed, None);
            let decoded = soap_envelope_unwrap(soap.as_bytes()).unwrap();
            assert!(verifier
                .verify_enveloped(&decoded.body_xml)
                .unwrap()
                .is_valid());
            let paos = soap_envelope_wrap(
                &signed,
                Some(r#"<paos:Response xmlns:paos="urn:liberty:paos:2003-08"/>"#),
            );
            let decoded = soap_envelope_unwrap(paos.as_bytes()).unwrap();
            assert!(verifier
                .verify_enveloped(&decoded.body_xml)
                .unwrap()
                .is_valid());
        }
        eprintln!(
            "{method:?}: XML sign={xml_sign_time:?}, Redirect encode/sign={redirect_sign_time:?}"
        );
        eprintln!(
            "{method:?}: signature={} bytes, redirect={} bytes, XML+Redirect test time={:?}",
            sig.len(),
            url.len(),
            start.elapsed()
        );
    }
}

#[test]
fn policy_inventory_is_explicit_and_alias_sensitive() {
    for &method in SignatureMethod::all() {
        assert_eq!(SignatureMethod::from_uri(method.uri()), Some(method));
        assert!(gamlastan::security::signature::is_known_algorithm(
            method.uri()
        ));
        assert_eq!(
            AlgorithmPolicy::post_quantum_only().allows_signature_algorithm(method.uri()),
            method.is_post_quantum()
        );
        assert!(
            AlgorithmPolicy::classical_and_post_quantum().allows_signature_algorithm(method.uri())
        );
        assert_eq!(
            AlgorithmPolicy::default().allows_signature_algorithm(method.uri()),
            !method.is_post_quantum()
        );
    }
    let exact = AlgorithmPolicy::allow_only(
        [SignatureMethod::MlDsa44.uri()],
        [DigestMethod::Sha256.uri()],
    );
    assert!(!exact.allows_signature_algorithm(SignatureMethod::MlDsa44Xmlsec.uri()));
    for &digest in DigestMethod::all() {
        assert_eq!(DigestMethod::from_uri(digest.uri()), Some(digest));
        assert!(AlgorithmPolicy::post_quantum_only().allows_digest_algorithm(digest.uri()));
    }
}

#[test]
fn active_identity_and_mixed_rollover_are_not_order_dependent() {
    use kryptering::{generate_ml_dsa, MlDsaVariant};
    let pq = bergshamra_keys::Key::new(
        generate_ml_dsa(MlDsaVariant::MlDsa44).unwrap(),
        KeyUsage::Any,
    );
    let second_pq = bergshamra_keys::Key::new(
        generate_ml_dsa(MlDsaVariant::MlDsa44).unwrap(),
        KeyUsage::Any,
    );
    let ec = loader::load_pem_auto(include_bytes!("fixtures/ec256-key.pem"), None).unwrap();
    for (active, other, method, wrong) in [
        (
            &pq,
            &ec,
            SignatureMethod::MlDsa44,
            SignatureMethod::EcdsaSha256,
        ),
        (
            &ec,
            &pq,
            SignatureMethod::EcdsaSha256,
            SignatureMethod::MlDsa44,
        ),
    ] {
        let mut keys = manager(active.clone());
        keys.add_key(other.clone());
        let signer = SamlSigner::new(keys);
        assert_eq!(signer.signature_method_uri().unwrap(), method.uri());
        assert!(signer.signature_method_uri_for(Some(wrong)).is_err());
        let signature = signer
            .sign_redirect_query(b"rollover", method.uri())
            .unwrap();
        for reverse in [false, true] {
            let mut keys = manager(second_pq.clone());
            if reverse {
                keys.add_key(active.clone());
                keys.add_key(other.clone());
            } else {
                keys.add_key(other.clone());
                keys.add_key(active.clone());
            }
            let verifier = SamlVerifier::new(keys)
                .with_algorithm_policy(AlgorithmPolicy::classical_and_post_quantum());
            assert!(verifier
                .verify_redirect_query(b"rollover", &signature, method.uri())
                .unwrap());
        }
        let mut prohibited = active.clone();
        prohibited.usage = KeyUsage::Encrypt;
        let verifier = SamlVerifier::new(manager(prohibited))
            .with_algorithm_policy(AlgorithmPolicy::classical_and_post_quantum());
        assert!(verifier
            .verify_redirect_query(b"rollover", &signature, method.uri())
            .is_err());
    }
    let signer = SamlSigner::new(manager(pq));
    assert!(signer
        .validate_certificate(&fixture("ml-dsa-44", "cert.der"))
        .is_err());
}

#[test]
fn configured_capabilities_roundtrip_and_negotiate_pq_without_broadening_profiles() {
    use gamlastan::crypto::SigningPreference;
    use gamlastan::metadata::MdExtensions;
    let preference = SigningPreference::new()
        .with_signature_methods(vec![
            SignatureMethod::MlDsa65,
            SignatureMethod::MlDsa44Xmlsec,
        ])
        .with_digest_methods(vec![DigestMethod::Sha3_384]);
    let metadata = MdExtensions::from_extensions(&preference.metadata_extensions());
    assert_eq!(
        metadata.signing_methods,
        vec![
            SignatureMethod::MlDsa65.uri(),
            SignatureMethod::MlDsa44Xmlsec.uri()
        ]
    );
    let selected = preference.resolve(&[SignatureMethod::MlDsa44Xmlsec.uri().into()], &[]);
    assert_eq!(selected.signature, Some(SignatureMethod::MlDsa44Xmlsec));
    assert_eq!(selected.digest, Some(DigestMethod::Sha3_384));
    assert_eq!(
        preference
            .resolve(&[SignatureMethod::SlhDsaSha2_256f.uri().into()], &[])
            .signature,
        Some(SignatureMethod::MlDsa65)
    );
}

#[test]
fn pq_response_assertion_denial_and_protocol_messages() {
    use gamlastan::crypto::SigningAlgorithms;
    use gamlastan::profiles::sso::idp::sign_response_xml_with;
    for (name, method) in [
        ("ml-dsa-44", SignatureMethod::MlDsa44),
        ("slh-dsa-sha2-256f", SignatureMethod::SlhDsaSha2_256fXmlsec),
    ] {
        let cert = fixture(name, "cert.der");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&cert);
        let signer = SamlSigner::new(manager(
            loader::load_pem_auto(&fixture(name, "key.pem"), None).unwrap(),
        ));
        let verifier = SamlVerifier::new(manager(loader::load_x509_cert_der(&cert).unwrap()))
            .with_algorithm_policy(AlgorithmPolicy::post_quantum_only());
        let algorithms = SigningAlgorithms {
            signature: Some(method),
            digest: Some(DigestMethod::Sha3_512),
        };
        let response = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response"><saml:Issuer>https://pqc.example</saml:Issuer><samlp:Status/><saml:Assertion ID="_assertion"><saml:Issuer>https://pqc.example</saml:Issuer></saml:Assertion></samlp:Response>"#;
        let signed = sign_response_xml_with(
            response,
            &signer,
            &b64,
            "_response",
            Some("_assertion"),
            true,
            true,
            &algorithms,
        )
        .unwrap();
        let results = verifier.verify_all_enveloped(&signed).unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|result| result.is_valid()));
        assert!(
            signed.find("URI=\"#_response\"").unwrap()
                < signed.find("URI=\"#_assertion\"").unwrap()
        );
        let denial=response.replace(r#"<saml:Assertion ID="_assertion"><saml:Issuer>https://pqc.example</saml:Issuer></saml:Assertion>"#,"");
        let denial = sign_response_xml_with(
            &denial,
            &signer,
            &b64,
            "_response",
            None,
            false,
            true,
            &algorithms,
        )
        .unwrap();
        assert!(verifier.verify_enveloped(&denial).unwrap().is_valid());
        for message in [
            "AuthnRequest",
            "LogoutRequest",
            "LogoutResponse",
            "ArtifactResolve",
            "ArtifactResponse",
        ] {
            let template = signature_template_with_digest(
                "_message",
                &b64,
                method.uri(),
                DigestMethod::Sha256.uri(),
            );
            let xml = format!(
                r#"<samlp:{message} xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_message">{template}</samlp:{message}>"#
            );
            let signed = signer.sign_enveloped(&xml).unwrap();
            assert!(verifier.verify_enveloped(&signed).unwrap().is_valid());
        }
    }
}

#[test]
fn pq_certificates_survive_metadata_roundtrip_and_remain_signing_only() {
    use gamlastan::{
        metadata::EntityDescriptorRef,
        xml::{parse_saml, parse_secure_metadata, SamlSerialize},
    };
    for &method in SignatureMethod::all()
        .iter()
        .filter(|m| m.is_post_quantum())
        .take(9)
    {
        let name = method.uri().split('#').next_back().unwrap();
        let cert = fixture(name, "cert.der");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&cert);
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://pqc.example"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://pqc.example/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>"#
        );
        let doc = parse_secure_metadata(&xml).unwrap();
        let entity = parse_saml::<EntityDescriptorRef<'_>>(&doc)
            .unwrap()
            .to_owned();
        let serialized = entity.to_xml_string().unwrap();
        let doc = parse_secure_metadata(&serialized).unwrap();
        let entity = parse_saml::<EntityDescriptorRef<'_>>(&doc)
            .unwrap()
            .to_owned();
        let descriptor = &entity.sp_sso_descriptors()[0].sso_base.base.key_descriptors[0];
        assert!(descriptor.can_sign());
        assert!(!descriptor.can_encrypt());
        assert_eq!(descriptor.x509_certificates_der(), vec![cert]);
    }
}

#[test]
fn empty_contexts_verify_and_nonempty_contexts_fail_even_under_permissive_policy() {
    for (name, method, context) in [
        ("ml-dsa-44", SignatureMethod::MlDsa44, "MLDSAContextString"),
        (
            "slh-dsa-sha2-128f",
            SignatureMethod::SlhDsaSha2_128fXmlsec,
            "SLHDSAContextString",
        ),
    ] {
        let cert = fixture(name, "cert.der");
        let signer = SamlSigner::new(manager(
            loader::load_pem_auto(&fixture(name, "key.pem"), None).unwrap(),
        ));
        let verifier = SamlVerifier::new(manager(loader::load_x509_cert_der(&cert).unwrap()))
            .with_algorithm_policy(AlgorithmPolicy::permissive());
        let method_element = format!(r#"<ds:SignatureMethod Algorithm="{}"/>"#, method.uri());
        let empty = format!(
            r#"<ds:SignatureMethod Algorithm="{}"><pq:{context} xmlns:pq="http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#"></pq:{context}></ds:SignatureMethod>"#,
            method.uri()
        );
        let xml = unsigned(method, DigestMethod::Sha256, &cert).replace(&method_element, &empty);
        let signed = signer.sign_enveloped(&xml).unwrap();
        assert!(verifier.verify_enveloped(&signed).unwrap().is_valid());
        let nonempty = xml.replace(
            &format!("></pq:{context}>"),
            &format!(">AA==</pq:{context}>"),
        );
        assert!(signer.sign_enveloped(&nonempty).is_err());
        let error = verifier
            .verify_enveloped(&nonempty)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Unsupported PQ signature parameters"),
            "{error}"
        );
    }
}
