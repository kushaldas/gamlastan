# gamlastan-actix

SAML 2.0 integration for [actix-web](https://actix.rs/), built on [gamlastan](https://crates.io/crates/gamlastan).

Provides ready-to-use extractors, responders, handlers, and middleware for implementing SAML Service Provider (SP) and Identity Provider (IdP) endpoints.

## Architecture

Three layers of abstraction:

1. **Adapters** (`request_adapter`, `response_adapter`) -- Low-level bridges between actix-web and gamlastan's framework-agnostic binding traits.
2. **Extractors & Responders** (`extractors`, `responders`) -- `FromRequest` and `Responder` implementations for actix-web handler signatures.
3. **Handlers** (`sp`, `idp`) -- Ready-to-use SP and IdP route handlers registered with `configure_sp()` / `configure_idp()`.

## SP Quick Start

```rust,no_run
use std::sync::Arc;
use actix_web::{web, App, HttpServer};
use gamlastan_actix::{
    SloCallback, SloInitiationCallback, SpConfig, SpSigningContext,
    sp::configure_sp,
};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Load IdP metadata (from file, URL, etc.)
    let idp_metadata = todo!("parse IdP metadata XML");

    let sp_config = SpConfig::new(
        "https://sp.example.com",        // SP entity ID
        "https://sp.example.com/acs",    // ACS URL
        idp_metadata,
    )
    .with_slo_url("https://sp.example.com/slo")
    .with_metadata_url("https://sp.example.com/metadata");

    let config = web::Data::new(sp_config);
    // The matching public certificate must be present in the SP metadata
    // trusted by the IdP.
    let signing_context: Arc<SpSigningContext> = todo!("load SP signing key");
    let signing_context = web::Data::new(signing_context);

    let slo_initiation_callback: SloInitiationCallback = Box::new(|request| {
        Box::pin(async move {
            let _ = request;
            // Authenticate the local session and return its full federated
            // NameID and SessionIndex values as SpLogoutTarget.
            todo!("load the authenticated local session's SAML identity")
        })
    });
    let slo_initiation_callback = web::Data::new(slo_initiation_callback);
    let slo_callback: SloCallback = Box::new(|event, request| Box::pin(async move {
        let _ = (event, request);
        // Await durable local-session invalidation and return its Result.
        // Never return Ok(()) while the local session is still valid.
        todo!("invalidate the local application session")
    }));
    let slo_callback = web::Data::new(slo_callback);

    HttpServer::new(move || {
        App::new()
            .app_data(config.clone())
            .app_data(signing_context.clone())
            .app_data(slo_initiation_callback.clone())
            .app_data(slo_callback.clone())
            .configure(configure_sp)
    })
    .bind("0.0.0.0:8080")?
    .run()
    .await
}
```

> **HTTPS is required for solicited login and logout.** The ready SP binds
> every AuthnRequest and LogoutRequest to the initiating browser with a
> `Secure`, `HttpOnly`
> `__Host-gamlastan_authn_state` cookie (five-minute lifetime, matching the
> request-tracker TTL). Browsers only store `Secure` cookies over HTTPS, so an
> SP served over plain HTTP — including local development — never receives the
> cookie back and every solicited response is rejected. Terminate TLS in front
> of the SP (or serve HTTPS directly) in every environment. IdP-initiated SSO
> responses must be enabled explicitly with
> `SecurityConfig::allow_unsolicited_responses`.

The SLO callback is asynchronous and fallible so applications can await an
external session store. It should make invalidation durable and idempotent
before returning `Ok(())`. On `Err`, gamlastan returns no SAML success, but the
message's replay or correlation reservation remains terminal and cannot be
retried.

SP-initiated logout obtains its NameID and SessionIndex values from the
`SloInitiationCallback`, which must bind them to the authenticated local
session. The ready handler ignores caller-supplied identity query parameters,
requires `SpSigningContext`, and signs the Redirect query before sending it.

## IdP Quick Start

```rust,no_run
use std::sync::Arc;
use actix_web::{web, App, HttpServer};
use gamlastan::metadata::types::entity_descriptor::EntityDescriptor;
use gamlastan_actix::{AuthnCallback, IdpConfig, IdpSigningContext, idp::configure_idp};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Parse and validate the SP's metadata before registering its SSO role.
    let trusted_sp = todo!("load trusted SP metadata");
    let config = IdpConfig::new(
        "https://idp.example.com",       // IdP entity ID
        "https://idp.example.com/sso",   // SSO URL
    )
    .with_signing_cert("base64-encoded-DER-cert")
    .with_trusted_sp(EntityDescriptor::for_sp("https://sp.example.com", trusted_sp));

    // Set up signing context with your private key
    let signing_ctx: Arc<IdpSigningContext> = todo!("load signing key");
    // Authenticate the request and return the subject, attributes, and session data.
    let authn_callback: AuthnCallback = Box::new(|processed, request| {
        todo!("authenticate the user for {processed:?} and {request:?}")
    });

    let config = web::Data::new(config);
    let signing = web::Data::new(signing_ctx);
    let authn_callback = web::Data::new(authn_callback);

    HttpServer::new(move || {
        App::new()
            .app_data(config.clone())
            .app_data(signing.clone())
            .app_data(authn_callback.clone())
            .configure(configure_idp)
    })
    .bind("0.0.0.0:9443")?
    .run()
    .await
}
```

## Features

- **SP handlers** -- Login initiation, ACS (Response processing), SLO, metadata generation
- **IdP handlers** -- SSO (AuthnRequest processing + Response creation), SLO, artifact resolution, metadata generation
- **Automatic binding detection** -- `SamlMessage` extractor auto-detects HTTP Redirect, POST, Artifact, SOAP, and PAOS bindings
- **Response/Assertion signing** -- `IdpSigningContext` with enveloped XML-DSig (inner-to-outer signing order)
- **Signed metadata** -- Both SP and IdP metadata endpoints produce signed XML
- **RelayState forwarding** -- Extracted from incoming requests and forwarded in responses
- **Authentication callback** -- IdP SSO handler delegates user authentication to an application-provided `AuthnCallback`
- **SAML auth middleware** -- Optional `SamlAuth` middleware for protecting routes

## License

BSD-2-Clause

## Checked signing contexts and PQ signatures

Prefer `IdpSigningContext::try_new(signer, cert_b64)` to validate that the
advertised certificate belongs to the active software or injected signer.
For SP Redirect signing, `SpSigningContext::try_new(signer, method)` derives
or validates the method. Software defaults follow the active key, including
the exact ML-DSA or SLH-DSA parameter set; RSA defaults remain RSA-SHA256.
Use an explicit PQ or combined `AlgorithmPolicy` on verification paths.
See [the PQ migration guide](../../docs/post-quantum.md) for aliases,
certificate trust, metadata negotiation, and Redirect size limitations.
