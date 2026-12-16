//! SAML 2.0 assertion and response validator.
//!
//! [`AssertionValidator`] implements the response/assertion validation checklist
//! used by the SP-side profile code. All applicable checks are evaluated and
//! recorded; a failed check marks the result invalid without hiding other
//! failures.
//!
//! Response-level checks include Destination, Issuer format, InResponseTo, and
//! response-signature status. Assertion-level checks include Issuer, signature
//! provenance, `ds:Object` rejection, time conditions, audience restrictions,
//! bearer SubjectConfirmation, replay, AuthnStatement, encryption, NameID, and
//! RelayState checks. Response envelope checks ensure success status and at
//! least one plaintext assertion.
//!
//! This layer validates decrypted assertions only. A response carrying only
//! `EncryptedAssertion` elements must be decrypted before validation.

use jiff::{SignedDuration, Timestamp};

use crate::core::assertion::types::Assertion;
use crate::core::constants::{CM_BEARER, NAMEID_ENTITY, NAMEID_PERSISTENT};
use crate::core::protocol::response::Response;

use crate::security::audience::evaluate_audience_restrictions;
use crate::security::clock::{is_not_before_valid, is_not_on_or_after_valid, is_within_age_limit};
use crate::security::conditions::{check_one_time_use, check_proxy_restriction};
use crate::security::config::SecurityConfig;
use crate::security::destination::verify_destination;
use crate::security::error::{SecurityError, ValidationCheck, ValidationResult};
use crate::security::name_id::PersistentIdStore;
use crate::security::recipient::verify_recipient;
use crate::security::relay_state::validate_relay_state_content;
use crate::security::replay::ReplayCache;
use crate::security::signature::contains_ds_object;

/// Parameters for validating a SAML Response.
pub struct ValidationParams<'a> {
    /// The URL at which the response was received (for Destination check).
    pub received_url: &'a str,
    /// The expected IdP entity ID.
    pub expected_idp_entity_id: &'a str,
    /// The SP entity ID (for audience restriction checks).
    pub sp_entity_id: &'a str,
    /// The ACS URL (for Recipient checks).
    pub acs_url: &'a str,
    /// The ID of the original AuthnRequest (None for unsolicited).
    pub expected_request_id: Option<&'a str>,
    /// The client's IP address (for optional Address check).
    pub client_address: Option<&'a str>,
    /// The RelayState value (for checks 31-32, if present).
    pub relay_state: Option<&'a str>,
    /// The raw XML of the response signature (for ds:Object check).
    /// None if no response-level signature is present.
    pub response_signature_xml: Option<&'a str>,
    /// Whether the response-level signature was cryptographically verified.
    pub response_signature_verified: Option<bool>,
    /// IDs whose XML-DSig references were cryptographically verified.
    ///
    /// These IDs must come from trusted XML-DSig verification over the exact
    /// response XML being validated. Signature element presence alone is not
    /// sufficient for this list. When
    /// [`SecurityConfig::require_signed_assertions`] is enabled, include IDs
    /// from all verified assertion signatures; a verified Response ID does not
    /// satisfy the direct assertion-signature check.
    pub verified_signed_ids: &'a [&'a str],
    /// Current proxy depth (for ProxyRestriction check).
    pub current_proxy_depth: u32,
    /// The current time (allows injection for testing).
    pub now: Timestamp,
}

/// The assertion validator implements the original 32-check validation
/// checklist, two response-envelope checks (33-34), and assertion age (35).
pub struct AssertionValidator<'a> {
    config: &'a SecurityConfig,
    replay_cache: Option<&'a dyn ReplayCache>,
    persistent_id_store: Option<&'a dyn PersistentIdStore>,
    persistent_id_principal: Option<&'a str>,
}

impl<'a> AssertionValidator<'a> {
    /// Create a new validator with the given configuration.
    pub fn new(config: &'a SecurityConfig) -> Self {
        Self {
            config,
            replay_cache: None,
            persistent_id_store: None,
            persistent_id_principal: None,
        }
    }

    /// Set the replay cache for assertion ID deduplication.
    pub fn with_replay_cache(mut self, cache: &'a dyn ReplayCache) -> Self {
        self.replay_cache = Some(cache);
        self
    }

    /// Set the persistent ID store and independent application principal used
    /// for E78 uniqueness enforcement.
    ///
    /// `principal` identifies the local account independently of the asserted
    /// persistent NameID. This prevents a new NameID from defining its own
    /// uniqueness lookup key.
    pub fn with_persistent_id_store(
        mut self,
        store: &'a dyn PersistentIdStore,
        principal: &'a str,
    ) -> Self {
        self.persistent_id_store = Some(store);
        self.persistent_id_principal = Some(principal);
        self
    }

    /// Validate a SAML Response and its contained assertions.
    ///
    /// Runs all applicable checks from the validation checklist (1-35).
    /// Returns a `ValidationResult` containing all check outcomes.
    pub fn validate_response(
        &self,
        response: &Response,
        params: &ValidationParams<'_>,
    ) -> ValidationResult {
        let mut result = ValidationResult::new();

        // === Response-level checks (1-4) ===
        self.check_response_level(response, params, &mut result);

        // === Response envelope checks ===
        self.check_response_success_and_assertions(response, &mut result);

        // === Assertion-level checks ===
        for assertion in &response.assertions {
            self.check_assertion_level(response, assertion, params, &mut result);
        }

        // === RelayState checks (31-32) ===
        if let Some(relay_state) = params.relay_state {
            self.check_relay_state(relay_state, &mut result);
        }

        result
    }

    fn check_response_success_and_assertions(
        &self,
        response: &Response,
        result: &mut ValidationResult,
    ) {
        if response.base.status.is_success() {
            result.add(ValidationCheck::pass(33, "Response status success"));
        } else {
            result.add(ValidationCheck::fail(
                33,
                "Response status success",
                SecurityError::ResponseNotSuccess(response.base.status.status_code.value.clone())
                    .to_string(),
            ));
        }

        // This validator operates on decrypted assertions only, so check 34
        // requires at least one plaintext `Assertion`. When the response
        // carries only `EncryptedAssertion` elements, report that specifically
        // so callers know decryption must run before validation rather than
        // treating the response as having no assertion at all.
        if response.assertions.is_empty() {
            let detail = if response.encrypted_assertions.is_empty() {
                SecurityError::MissingRequired("Assertion".to_string()).to_string()
            } else {
                "response carries only EncryptedAssertion; decrypt before validation".to_string()
            };
            result.add(ValidationCheck::fail(
                34,
                "Response contains plaintext assertion",
                detail,
            ));
        } else {
            result.add(ValidationCheck::pass(
                34,
                "Response contains plaintext assertion",
            ));
        }
    }

    /// Run response-level checks (1-4).
    fn check_response_level(
        &self,
        response: &Response,
        params: &ValidationParams<'_>,
        result: &mut ValidationResult,
    ) {
        let is_signed = response.base.has_signature;

        // Check 1: Destination matches received URL
        if self.config.verify_destination {
            match verify_destination(
                response.base.destination.as_deref(),
                params.received_url,
                is_signed,
            ) {
                Ok(()) => result.add(ValidationCheck::pass(1, "Destination matches URL")),
                Err(e) => result.add(ValidationCheck::fail(1, "Destination matches URL", e)),
            }
        } else {
            result.add(ValidationCheck::pass(
                1,
                "Destination matches URL (skipped)",
            ));
        }

        // Check 2: Issuer format is entity or omitted
        if let Some(ref issuer) = response.base.issuer {
            if let Some(ref format) = issuer.format {
                if format == NAMEID_ENTITY {
                    result.add(ValidationCheck::pass(2, "Issuer format valid"));
                } else {
                    result.add(ValidationCheck::fail(
                        2,
                        "Issuer format valid",
                        format!("Issuer format must be entity or omitted, got '{}'", format),
                    ));
                }
            } else {
                // Omitted format = entity (OK)
                result.add(ValidationCheck::pass(2, "Issuer format valid"));
            }
        } else {
            // No issuer on response - acceptable per spec
            result.add(ValidationCheck::pass(2, "Issuer format valid"));
        }

        // Check 3: InResponseTo matches request ID
        match (
            response.base.in_response_to.as_deref(),
            params.expected_request_id,
        ) {
            (Some(irt), Some(expected)) => {
                if irt == expected {
                    result.add(ValidationCheck::pass(3, "InResponseTo matches"));
                } else {
                    result.add(ValidationCheck::fail(
                        3,
                        "InResponseTo matches",
                        format!("Expected '{}', got '{}'", expected, irt),
                    ));
                }
            }
            (None, None) => {
                if self.config.allow_unsolicited_responses {
                    result.add(ValidationCheck::pass(3, "InResponseTo matches"));
                } else {
                    result.add(ValidationCheck::fail(
                        3,
                        "InResponseTo matches",
                        "Unsolicited response is not allowed by configuration",
                    ));
                }
            }
            (Some(irt), None) => {
                // The response claims to answer a request (it carries
                // InResponseTo) but no outstanding request was found — either the
                // tracker had no such ID, or it expired/was already consumed. A
                // genuinely IdP-initiated (unsolicited) response MUST NOT carry
                // InResponseTo, so a dangling value signals a stale, replayed, or
                // misdirected response. Fail closed rather than silently treating
                // it as unsolicited (CWE-345 / session fixation).
                result.add(ValidationCheck::fail(
                    3,
                    "InResponseTo matches",
                    format!(
                        "Response carries InResponseTo='{irt}' but no matching outstanding request"
                    ),
                ));
            }
            (None, Some(expected)) => {
                result.add(ValidationCheck::fail(
                    3,
                    "InResponseTo matches",
                    format!("Expected InResponseTo='{}' but none present", expected),
                ));
            }
        }

        // Check 4: Response signature valid if present
        if is_signed {
            match params.response_signature_verified {
                Some(true) => {
                    result.add(ValidationCheck::pass(4, "Response signature valid"));
                }
                Some(false) => {
                    result.add(ValidationCheck::fail(
                        4,
                        "Response signature valid",
                        "Response signature verification failed",
                    ));
                }
                None => {
                    result.add(ValidationCheck::fail(
                        4,
                        "Response signature valid",
                        "Response has signature but verification was not performed",
                    ));
                }
            }
        } else if self.config.require_signed_responses {
            result.add(ValidationCheck::fail(
                4,
                "Response signature valid",
                "Response signature required but not present",
            ));
        } else {
            result.add(ValidationCheck::pass(4, "Response signature valid"));
        }

        // Also check response signature for ds:Object (E91). Fail closed: a
        // signature fragment that cannot be parsed for this check must be
        // rejected, not waved through as "no ds:Object found" (CWE-693).
        if let Some(sig_xml) = params.response_signature_xml {
            if self.config.reject_signatures_with_ds_object {
                match contains_ds_object(sig_xml) {
                    Ok(true) => {
                        result.add(ValidationCheck::fail(
                            7,
                            "No ds:Object in signature",
                            "Response signature contains ds:Object (E91)",
                        ));
                    }
                    Ok(false) => {}
                    Err(e) => {
                        result.add(ValidationCheck::fail(
                            7,
                            "No ds:Object in signature",
                            format!("Could not parse response signature for E91 check: {e}"),
                        ));
                    }
                }
            }
        }
    }

    /// Run assertion-level checks (5-27) for a single assertion.
    fn check_assertion_level(
        &self,
        _response: &Response,
        assertion: &Assertion,
        params: &ValidationParams<'_>,
        result: &mut ValidationResult,
    ) {
        // Check 5: Issuer matches expected IdP
        if assertion.issuer.value == params.expected_idp_entity_id {
            result.add(ValidationCheck::pass(5, "Issuer matches IdP"));
        } else {
            result.add(ValidationCheck::fail(
                5,
                "Issuer matches IdP",
                format!(
                    "Expected '{}', got '{}'",
                    params.expected_idp_entity_id, assertion.issuer.value
                ),
            ));
        }

        // Check 6: Signature valid (MUST for POST)
        if assertion.has_signature {
            // A forged assertion can include a syntactically valid-looking
            // `<ds:Signature>` element. Accept it only when XML-DSig verification
            // proved that this assertion's own ID was signed by a trusted key.
            if params.verified_signed_ids.contains(&assertion.id.as_str()) {
                result.add(ValidationCheck::pass(6, "Assertion signature verified"));
            } else {
                result.add(ValidationCheck::fail(
                    6,
                    "Assertion signature verified",
                    "Assertion has signature markup but no verified signature references this assertion",
                ));
            }
        } else if self.config.require_signed_assertions {
            result.add(ValidationCheck::fail(
                6,
                "Assertion signature verified",
                "Assertion signature required but no verified assertion signature was found",
            ));
        } else {
            result.add(ValidationCheck::pass(6, "Assertion signature not required"));
        }

        // Check 7: No ds:Object (E91) - handled at response level if response sig present
        // For assertion-level signatures, the caller should provide the XML separately.
        // We add a pass by default here; the response-level check handles it.
        if !result.checks.iter().any(|c| c.check_number == 7) {
            result.add(ValidationCheck::pass(7, "No ds:Object in signature"));
        }

        // Check 8: Algorithm supported (E81)
        // This is informational - bergshamra handles actual algorithm support.
        result.add(ValidationCheck::pass(8, "Signature algorithm supported"));

        // Check 35: the local assertion-age policy is independent of the
        // issuer-selected Conditions window and must always be enforced.
        result.add(self.check_assertion_age(assertion.issue_instant, params.now));

        // Checks 9-13: Conditions
        if let Some(ref conditions) = assertion.conditions {
            // Check 9: NotBefore
            if let Some(not_before) = conditions.not_before {
                if is_not_before_valid(params.now, not_before, self.config.clock_skew_seconds) {
                    result.add(ValidationCheck::pass(9, "NotBefore valid"));
                } else {
                    result.add(ValidationCheck::fail(
                        9,
                        "NotBefore valid",
                        format!(
                            "Now {} is before NotBefore {} (skew: {}s)",
                            params.now, not_before, self.config.clock_skew_seconds
                        ),
                    ));
                }
            } else {
                result.add(ValidationCheck::pass(9, "NotBefore valid"));
            }

            // Check 10: NotOnOrAfter
            if let Some(not_on_or_after) = conditions.not_on_or_after {
                if is_not_on_or_after_valid(
                    params.now,
                    not_on_or_after,
                    self.config.clock_skew_seconds,
                ) {
                    result.add(ValidationCheck::pass(10, "NotOnOrAfter valid"));
                } else {
                    result.add(ValidationCheck::fail(
                        10,
                        "NotOnOrAfter valid",
                        format!(
                            "Now {} is at/after NotOnOrAfter {} (skew: {}s)",
                            params.now, not_on_or_after, self.config.clock_skew_seconds
                        ),
                    ));
                }
            } else {
                result.add(ValidationCheck::pass(10, "NotOnOrAfter valid"));
            }

            // Check 11: AudienceRestriction (E46)
            //
            // For SP-side Web Browser SSO validation an assertion MUST be
            // audience-bound to this SP. The generic E46 helper treats an empty
            // restriction list as "unconstrained" (returns true); accepting that
            // here let an assertion with `<Conditions>` but no
            // `<AudienceRestriction>` pass as if it were scoped to us. Fail
            // closed when no restriction is present so a stolen/misissued
            // assertion cannot be replayed against an arbitrary SP (CWE-345).
            if conditions.audience_restrictions.is_empty() {
                result.add(ValidationCheck::fail(
                    11,
                    "AudienceRestriction satisfied",
                    "Assertion Conditions carry no AudienceRestriction binding this SP",
                ));
            } else if evaluate_audience_restrictions(
                &conditions.audience_restrictions,
                params.sp_entity_id,
            ) {
                result.add(ValidationCheck::pass(11, "AudienceRestriction satisfied"));
            } else {
                result.add(ValidationCheck::fail(
                    11,
                    "AudienceRestriction satisfied",
                    format!(
                        "SP '{}' is not in any audience restriction",
                        params.sp_entity_id
                    ),
                ));
            }

            // Check 12: OneTimeUse
            result.add(check_one_time_use(conditions.one_time_use));

            // Check 13: ProxyRestriction
            let proxy_limit = conditions
                .proxy_restriction
                .as_ref()
                .and_then(|pr| pr.count);
            result.add(check_proxy_restriction(
                proxy_limit,
                params.current_proxy_depth,
            ));
        } else {
            // Web Browser SSO bearer assertions must be scoped to this SP and
            // have an assertion-level expiry. Without Conditions, a stolen
            // assertion is harder to bind to an audience or lifetime, so fail
            // the security-significant checks and leave optional conditions as
            // informational passes.
            result.add(ValidationCheck::pass(9, "NotBefore valid"));
            result.add(ValidationCheck::fail(
                10,
                "NotOnOrAfter valid",
                "Assertion Conditions with NotOnOrAfter are required",
            ));
            result.add(ValidationCheck::fail(
                11,
                "AudienceRestriction satisfied",
                "Assertion Conditions with AudienceRestriction are required",
            ));
            result.add(ValidationCheck::pass(12, "OneTimeUse condition"));
            result.add(ValidationCheck::pass(13, "ProxyRestriction count"));
        }

        // Checks 14-19: SubjectConfirmation (Bearer)
        self.check_subject_confirmation(assertion, params, result);

        // Check 20: Replay detection
        self.check_replay(assertion, params, result);

        // Checks 21-23: AuthnStatement
        self.check_authn_statements(assertion, params, result);

        // Check 24: CBC encryption integrity (E93)
        // This is informational at this level - actual encryption check is done
        // when decrypting EncryptedAssertions.
        result.add(ValidationCheck::pass(24, "CBC integrity check"));

        // Checks 25-27: NameID
        self.check_name_id(assertion, params, result);
    }

    /// Run SubjectConfirmation checks (14-19).
    fn check_subject_confirmation(
        &self,
        assertion: &Assertion,
        params: &ValidationParams<'_>,
        result: &mut ValidationResult,
    ) {
        let subject = match &assertion.subject {
            Some(s) => s,
            None => {
                result.add(ValidationCheck::fail(
                    14,
                    "Bearer confirmation method",
                    "No Subject element in assertion",
                ));
                return;
            }
        };

        // Find a bearer SubjectConfirmation
        let bearer_confirmation = subject
            .subject_confirmations
            .iter()
            .find(|sc| sc.method == CM_BEARER);

        let sc = match bearer_confirmation {
            Some(sc) => sc,
            None => {
                result.add(ValidationCheck::fail(
                    14,
                    "Bearer confirmation method",
                    "No bearer SubjectConfirmation found",
                ));
                return;
            }
        };

        // Check 14: Method = bearer
        result.add(ValidationCheck::pass(14, "Bearer confirmation method"));

        let scd = match &sc.subject_confirmation_data {
            Some(d) => d,
            None => {
                result.add(ValidationCheck::fail(
                    15,
                    "Recipient matches ACS URL",
                    "No SubjectConfirmationData in bearer confirmation",
                ));
                return;
            }
        };

        // Check 15: Recipient matches ACS URL
        if self.config.verify_recipient {
            match verify_recipient(scd.recipient.as_deref(), params.acs_url) {
                Ok(()) => result.add(ValidationCheck::pass(15, "Recipient matches ACS URL")),
                Err(e) => result.add(ValidationCheck::fail(15, "Recipient matches ACS URL", e)),
            }
        } else {
            result.add(ValidationCheck::pass(
                15,
                "Recipient matches ACS URL (skipped)",
            ));
        }

        // Check 16: NotOnOrAfter not expired
        if let Some(not_on_or_after) = scd.not_on_or_after {
            if is_not_on_or_after_valid(params.now, not_on_or_after, self.config.clock_skew_seconds)
            {
                result.add(ValidationCheck::pass(
                    16,
                    "SubjectConfirmation NotOnOrAfter",
                ));
            } else {
                result.add(ValidationCheck::fail(
                    16,
                    "SubjectConfirmation NotOnOrAfter",
                    format!(
                        "SubjectConfirmationData NotOnOrAfter {} has passed (skew: {}s)",
                        not_on_or_after, self.config.clock_skew_seconds
                    ),
                ));
            }
        } else {
            result.add(ValidationCheck::fail(
                16,
                "SubjectConfirmation NotOnOrAfter",
                "Bearer SubjectConfirmationData NotOnOrAfter is required",
            ));
        }

        // Check 17: InResponseTo matches
        match (scd.in_response_to.as_deref(), params.expected_request_id) {
            (Some(irt), Some(expected)) => {
                if irt == expected {
                    result.add(ValidationCheck::pass(
                        17,
                        "SubjectConfirmation InResponseTo",
                    ));
                } else {
                    result.add(ValidationCheck::fail(
                        17,
                        "SubjectConfirmation InResponseTo",
                        format!("Expected '{}', got '{}'", expected, irt),
                    ));
                }
            }
            (None, None) => {
                if self.config.allow_unsolicited_responses {
                    result.add(ValidationCheck::pass(
                        17,
                        "SubjectConfirmation InResponseTo",
                    ));
                } else {
                    result.add(ValidationCheck::fail(
                        17,
                        "SubjectConfirmation InResponseTo",
                        "Unsolicited response is not allowed by configuration",
                    ));
                }
            }
            (Some(irt), None) => {
                // Dangling InResponseTo on the bearer SubjectConfirmationData: it
                // claims to answer a request we are not tracking. Same rationale
                // as response check 3 — fail closed instead of treating it as an
                // unsolicited context (CWE-345 / session fixation).
                result.add(ValidationCheck::fail(
                    17,
                    "SubjectConfirmation InResponseTo",
                    format!(
                        "SubjectConfirmation carries InResponseTo='{irt}' but no matching outstanding request"
                    ),
                ));
            }
            (None, Some(expected)) => {
                result.add(ValidationCheck::fail(
                    17,
                    "SubjectConfirmation InResponseTo",
                    format!("Expected InResponseTo='{}' but none present", expected),
                ));
            }
        }

        // Check 18: NotBefore NOT present (per Profiles 4.1.4.2)
        if scd.not_before.is_some() {
            result.add(ValidationCheck::fail(
                18,
                "Bearer NotBefore absent",
                "NotBefore MUST NOT be present in bearer SubjectConfirmationData",
            ));
        } else {
            result.add(ValidationCheck::pass(18, "Bearer NotBefore absent"));
        }

        // Check 19: Address matches client IP (optional)
        if self.config.check_client_address {
            match (&scd.address, params.client_address) {
                (Some(expected_addr), Some(actual_addr)) => {
                    if expected_addr == actual_addr {
                        result.add(ValidationCheck::pass(19, "Client address matches"));
                    } else {
                        result.add(ValidationCheck::fail(
                            19,
                            "Client address matches",
                            format!(
                                "Expected address '{}', got '{}'",
                                expected_addr, actual_addr
                            ),
                        ));
                    }
                }
                (Some(_expected_addr), None) => {
                    result.add(ValidationCheck::fail(
                        19,
                        "Client address matches",
                        "SubjectConfirmationData has Address but client address is unknown",
                    ));
                }
                (None, _) => {
                    // No Address in confirmation data - OK
                    result.add(ValidationCheck::pass(19, "Client address matches"));
                }
            }
        } else {
            result.add(ValidationCheck::pass(
                19,
                "Client address matches (skipped)",
            ));
        }
    }

    /// Run replay check (20).
    fn check_replay(
        &self,
        assertion: &Assertion,
        params: &ValidationParams<'_>,
        result: &mut ValidationResult,
    ) {
        if let Some(cache) = self.replay_cache {
            // The assertion remains acceptable through the configured clock
            // skew, so retain its ID for that entire acceptance window too.
            // Otherwise a replay just after the raw NotOnOrAfter would be
            // accepted while validation still considers the assertion valid.
            let skew = SignedDuration::from_secs(
                i64::try_from(self.config.clock_skew_seconds).unwrap_or(i64::MAX),
            );
            let max_age = SignedDuration::from_secs(
                i64::try_from(self.config.max_assertion_age_seconds).unwrap_or(i64::MAX),
            );
            let latest_accepted_issue_instant =
                params.now.checked_add(skew).unwrap_or(Timestamp::MAX);
            let age_expiry = assertion
                .issue_instant
                .min(latest_accepted_issue_instant)
                .checked_add(max_age)
                // `is_within_age_limit` compares whole seconds, so an
                // assertion can remain acceptable for almost one more second
                // beyond the nominal maximum age.
                .and_then(|expiry| expiry.checked_add(SignedDuration::from_secs(1)))
                .unwrap_or(Timestamp::MAX);
            let expiry = match assertion
                .conditions
                .as_ref()
                .and_then(|c| c.not_on_or_after)
            {
                Some(expiry) => expiry
                    .checked_add(skew)
                    .unwrap_or(Timestamp::MAX)
                    .min(age_expiry),
                None => age_expiry,
            };

            if cache.check_and_insert(&assertion.id, expiry) {
                result.add(ValidationCheck::pass(20, "Assertion ID not replayed"));
            } else {
                result.add(ValidationCheck::fail(
                    20,
                    "Assertion ID not replayed",
                    format!("Assertion ID '{}' was previously used", assertion.id),
                ));
            }
        } else {
            result.add(ValidationCheck::fail(
                20,
                "Assertion ID not replayed",
                "Replay protection is required but no replay cache is configured",
            ));
        }
    }

    /// Run AuthnStatement checks (21-23).
    fn check_authn_statements(
        &self,
        assertion: &Assertion,
        params: &ValidationParams<'_>,
        result: &mut ValidationResult,
    ) {
        // Check 21: At least one AuthnStatement present
        if assertion.authn_statements.is_empty() {
            result.add(ValidationCheck::fail(
                21,
                "AuthnStatement present",
                "No AuthnStatement in assertion",
            ));
            return;
        }
        result.add(ValidationCheck::pass(21, "AuthnStatement present"));

        // Check 22: SessionIndex present for SLO support
        let has_session_index = assertion
            .authn_statements
            .iter()
            .any(|s| s.session_index.is_some());
        if has_session_index {
            result.add(ValidationCheck::pass(22, "SessionIndex present"));
        } else {
            // Not having SessionIndex is a warning, not a hard failure
            // (it means SLO won't work, but SSO still functions)
            result.add(ValidationCheck::pass(22, "SessionIndex present (optional)"));
        }

        // Check 23: SessionNotOnOrAfter honored as upper bound (E79)
        for stmt in &assertion.authn_statements {
            if let Some(session_not_on_or_after) = stmt.session_not_on_or_after {
                if is_not_on_or_after_valid(
                    params.now,
                    session_not_on_or_after,
                    self.config.clock_skew_seconds,
                ) {
                    result.add(ValidationCheck::pass(23, "SessionNotOnOrAfter valid"));
                } else {
                    result.add(ValidationCheck::fail(
                        23,
                        "SessionNotOnOrAfter valid",
                        format!(
                            "Session expired at {} (E79: upper bound)",
                            session_not_on_or_after
                        ),
                    ));
                }
            } else {
                result.add(ValidationCheck::pass(23, "SessionNotOnOrAfter valid"));
            }
        }
    }

    /// Run NameID checks (25-27).
    fn check_name_id(
        &self,
        assertion: &Assertion,
        params: &ValidationParams<'_>,
        result: &mut ValidationResult,
    ) {
        let subject = match &assertion.subject {
            Some(s) => s,
            None => {
                result.add(ValidationCheck::pass(25, "NameIDPolicy Format"));
                result.add(ValidationCheck::pass(26, "Persistent ID unique"));
                result.add(ValidationCheck::pass(27, "AllowCreate semantics"));
                return;
            }
        };

        // Check 25: NameIDPolicy Format adherence (E15)
        // This is primarily an IdP-side check; on SP side we just note it passes
        result.add(ValidationCheck::pass(25, "NameIDPolicy Format"));

        // Check 26: Persistent IDs never reassigned (E78)
        if self.config.enforce_persistent_id_uniqueness {
            if let Some(ref name_id) = subject.name_id {
                match name_id {
                    crate::core::assertion::name_id::NameIdOrEncryptedId::NameId(nid) => {
                        if nid.format.as_deref() == Some(NAMEID_PERSISTENT) {
                            if let (Some(store), Some(principal)) =
                                (self.persistent_id_store, self.persistent_id_principal)
                            {
                                match store.check_and_record(
                                    &nid.value,
                                    params.sp_entity_id,
                                    principal,
                                ) {
                                    Ok(()) => {
                                        result
                                            .add(ValidationCheck::pass(26, "Persistent ID unique"));
                                    }
                                    Err(e) => {
                                        result.add(ValidationCheck::fail(
                                            26,
                                            "Persistent ID unique",
                                            e,
                                        ));
                                    }
                                }
                            } else {
                                result.add(ValidationCheck::fail(
                                    26,
                                    "Persistent ID unique",
                                    "Persistent ID enforcement requires a store and an independent local principal",
                                ));
                            }
                        } else {
                            result.add(ValidationCheck::pass(26, "Persistent ID unique"));
                        }
                    }
                    crate::core::assertion::name_id::NameIdOrEncryptedId::EncryptedId(_) => {
                        // Can't check encrypted NameID
                        result.add(ValidationCheck::pass(
                            26,
                            "Persistent ID unique (encrypted)",
                        ));
                    }
                }
            } else {
                result.add(ValidationCheck::pass(26, "Persistent ID unique"));
            }
        } else {
            result.add(ValidationCheck::pass(26, "Persistent ID unique (skipped)"));
        }

        // Check 27: AllowCreate semantics (E14)
        // This is informational on the SP side (IdP decides whether to create)
        result.add(ValidationCheck::pass(27, "AllowCreate semantics"));
    }

    /// Run RelayState checks (31-32).
    fn check_relay_state(&self, relay_state: &str, result: &mut ValidationResult) {
        // Check 31: Max 80 bytes
        if relay_state.len() <= crate::security::relay_state::MAX_RELAY_STATE_BYTES {
            result.add(ValidationCheck::pass(31, "RelayState length"));
        } else {
            result.add(ValidationCheck::fail(
                31,
                "RelayState length",
                format!(
                    "RelayState is {} bytes, exceeds 80-byte limit",
                    relay_state.len()
                ),
            ));
        }

        // Check 32: XSS/CSRF sanitization (E90)
        if self.config.sanitize_relay_state {
            match validate_relay_state_content(relay_state) {
                Ok(()) => result.add(ValidationCheck::pass(32, "RelayState sanitized")),
                Err(e) => result.add(ValidationCheck::fail(32, "RelayState sanitized", e)),
            }
        } else {
            result.add(ValidationCheck::pass(32, "RelayState sanitized (skipped)"));
        }
    }

    /// Convenience: validate a response and return a simple Ok/Err result.
    ///
    /// Returns `Ok(())` if all checks pass, or `Err(failures)` with the list
    /// of failed checks.
    pub fn validate_response_simple(
        &self,
        response: &Response,
        params: &ValidationParams<'_>,
    ) -> Result<(), Vec<ValidationCheck>> {
        let result = self.validate_response(response, params);
        if result.is_valid() {
            Ok(())
        } else {
            Err(result.failures().into_iter().cloned().collect())
        }
    }

    /// Validate assertion age against the configured maximum.
    pub fn check_assertion_age(&self, issue_instant: Timestamp, now: Timestamp) -> ValidationCheck {
        let skew = SignedDuration::from_secs(
            i64::try_from(self.config.clock_skew_seconds).unwrap_or(i64::MAX),
        );
        let latest_accepted = now.checked_add(skew).unwrap_or(Timestamp::MAX);
        if issue_instant > latest_accepted {
            ValidationCheck::fail(
                35,
                "Assertion age within limit",
                format!(
                    "Assertion issued at {} is in the future beyond accepted clock skew of {}s",
                    issue_instant, self.config.clock_skew_seconds
                ),
            )
        } else if is_within_age_limit(now, issue_instant, self.config.max_assertion_age_seconds) {
            ValidationCheck::pass(35, "Assertion age within limit")
        } else {
            ValidationCheck::fail(
                35,
                "Assertion age within limit",
                format!(
                    "Assertion issued at {} exceeds max age of {}s",
                    issue_instant, self.config.max_assertion_age_seconds
                ),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::assertion::authn::{AuthnContext, AuthnStatement};
    use crate::core::assertion::conditions::{AudienceRestriction, Conditions};
    use crate::core::assertion::issuer::Issuer;
    use crate::core::assertion::name_id::{NameId, NameIdOrEncryptedId};
    use crate::core::assertion::subject::{Subject, SubjectConfirmation, SubjectConfirmationData};
    use crate::core::constants::*;
    use crate::core::identifiers::SamlVersion;
    use crate::core::protocol::response::{Response, ResponseBase};
    use crate::core::protocol::status::Status;
    use crate::security::name_id::InMemoryPersistentIdStore;
    use crate::security::replay::InMemoryReplayCache;
    use jiff::SignedDuration;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingReplayCache {
        expiry: Mutex<Option<Timestamp>>,
    }

    impl ReplayCache for RecordingReplayCache {
        fn check_and_insert(&self, _id: &str, expiry: Timestamp) -> bool {
            *self.expiry.lock().unwrap() = Some(expiry);
            true
        }

        fn cleanup(&self) {}
    }

    fn make_valid_response(now: Timestamp) -> Response {
        Response {
            base: ResponseBase {
                id: "_resp_123".to_string(),
                version: SamlVersion::V2_0,
                issue_instant: now,
                destination: Some("https://sp.example.com/acs".to_string()),
                consent: None,
                issuer: Some(Issuer::entity("https://idp.example.com")),
                has_signature: false,
                in_response_to: Some("_req_456".to_string()),
                status: Status::success(),
            },
            assertions: vec![Assertion {
                id: "_assertion_789".to_string(),
                issue_instant: now,
                version: SamlVersion::V2_0,
                issuer: Issuer::entity("https://idp.example.com"),
                has_signature: false,
                subject: Some(Subject {
                    name_id: Some(NameIdOrEncryptedId::NameId(NameId {
                        value: "user@example.com".to_string(),
                        format: Some(NAMEID_EMAIL.to_string()),
                        name_qualifier: None,
                        sp_name_qualifier: None,
                        sp_provided_id: None,
                    })),
                    subject_confirmations: vec![SubjectConfirmation {
                        method: CM_BEARER.to_string(),
                        name_id: None,
                        subject_confirmation_data: Some(SubjectConfirmationData {
                            not_before: None,
                            not_on_or_after: Some(now + SignedDuration::from_secs(300)),
                            recipient: Some("https://sp.example.com/acs".to_string()),
                            in_response_to: Some("_req_456".to_string()),
                            address: None,
                            key_info_x509_certs: vec![],
                        }),
                    }],
                }),
                conditions: Some(Conditions {
                    not_before: Some(now - SignedDuration::from_secs(60)),
                    not_on_or_after: Some(now + SignedDuration::from_secs(300)),
                    audience_restrictions: vec![AudienceRestriction {
                        audiences: vec!["https://sp.example.com".to_string()],
                    }],
                    one_time_use: false,
                    proxy_restriction: None,
                }),
                advice: None,
                authn_statements: vec![AuthnStatement {
                    authn_instant: now,
                    session_index: Some("_session_001".to_string()),
                    session_not_on_or_after: Some(now + SignedDuration::from_secs(3600)),
                    subject_locality: None,
                    authn_context: AuthnContext {
                        authn_context_class_ref: Some(
                            AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT.to_string(),
                        ),
                        authn_context_decl_ref: None,
                        authenticating_authorities: vec![],
                    },
                }],
                authz_decision_statements: vec![],
                attribute_statements: vec![],
            }],
            encrypted_assertions: vec![],
        }
    }

    fn make_params(now: Timestamp) -> ValidationParams<'static> {
        ValidationParams {
            received_url: "https://sp.example.com/acs",
            expected_idp_entity_id: "https://idp.example.com",
            sp_entity_id: "https://sp.example.com",
            acs_url: "https://sp.example.com/acs",
            expected_request_id: Some("_req_456"),
            client_address: None,
            relay_state: None,
            response_signature_xml: None,
            response_signature_verified: None,
            verified_signed_ids: &[],
            current_proxy_depth: 0,
            now,
        }
    }

    #[test]
    fn test_valid_response_passes_all_checks() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let response = make_valid_response(now);
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(
            failures.is_empty(),
            "Expected no failures, got: {:?}",
            failures
        );
    }

    #[test]
    fn test_response_signature_does_not_satisfy_required_assertion_signature() {
        let now = Timestamp::now();
        let config = SecurityConfig::default();
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.base.has_signature = true;
        let response_id = response.base.id.as_str();
        let verified_ids = [response_id];
        let params = ValidationParams {
            response_signature_verified: Some(true),
            verified_signed_ids: &verified_ids,
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(
            failures.iter().any(|c| c.check_number == 6),
            "response signature must not satisfy direct assertion-signature requirement; failures: {failures:?}"
        );
    }

    #[test]
    fn test_required_assertion_signature_accepts_direct_verified_assertion_id() {
        let now = Timestamp::now();
        let config = SecurityConfig::default();
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        response.assertions[0].has_signature = true;
        let assertion_id = response.assertions[0].id.as_str();
        let verified_ids = [assertion_id];
        let params = ValidationParams {
            verified_signed_ids: &verified_ids,
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        assert!(
            result.is_valid(),
            "directly verified assertion signature should pass; failures: {:?}",
            result.failures()
        );
    }

    #[test]
    fn test_response_status_must_be_success() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.base.status = Status::requester(Some("cancelled".to_string()));
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        assert!(result.failures().iter().any(|c| c.check_number == 33));
        assert!(validator
            .validate_response_simple(&response, &params)
            .is_err());
    }

    #[test]
    fn test_response_must_contain_assertion() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions.clear();
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        assert!(result.failures().iter().any(|c| c.check_number == 34));
        assert!(validator
            .validate_response_simple(&response, &params)
            .is_err());
    }

    #[test]
    fn test_encrypted_only_response_reports_decrypt_needed() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        // Move the assertion out to the encrypted slot: no plaintext assertion
        // remains, but the response is not truly assertionless.
        response.assertions.clear();
        response
            .encrypted_assertions
            .push(crate::core::assertion::types::EncryptedAssertion {
                raw: b"<enc/>".to_vec(),
            });
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let check_34 = result
            .checks
            .iter()
            .find(|c| c.check_number == 34)
            .expect("check 34 present");
        assert!(!check_34.passed);
        assert!(check_34
            .detail
            .as_deref()
            .unwrap()
            .contains("decrypt before validation"));
    }

    #[test]
    fn test_destination_mismatch() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.base.destination = Some("https://evil.com/acs".to_string());
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 1));
    }

    #[test]
    fn test_issuer_mismatch() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0].issuer = Issuer::entity("https://evil-idp.com");
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 5));
    }

    #[test]
    fn test_audience_restriction_failed() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0]
            .conditions
            .as_mut()
            .unwrap()
            .audience_restrictions = vec![AudienceRestriction {
            audiences: vec!["https://other-sp.com".to_string()],
        }];
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 11));
    }

    #[test]
    fn test_expired_assertion() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        // Set NotOnOrAfter to 10 minutes ago (beyond 3 minute skew)
        response.assertions[0]
            .conditions
            .as_mut()
            .unwrap()
            .not_on_or_after = Some(now - SignedDuration::from_secs(600));
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 10));
    }

    #[test]
    fn test_missing_conditions_fails_audience_and_expiry() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0].conditions = None;
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 10));
        assert!(failures.iter().any(|c| c.check_number == 11));
    }

    #[test]
    fn test_missing_bearer_not_on_or_after_fails() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0]
            .subject
            .as_mut()
            .unwrap()
            .subject_confirmations[0]
            .subject_confirmation_data
            .as_mut()
            .unwrap()
            .not_on_or_after = None;
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 16));
    }

    #[test]
    fn test_replay_detection() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&cache);
        let response = make_valid_response(now);
        let params = make_params(now);

        // First validation should pass
        let result = validator.validate_response(&response, &params);
        assert!(result.is_valid());

        // Second validation should detect replay
        let result2 = validator.validate_response(&response, &params);
        let failures = result2.failures();
        assert!(failures.iter().any(|c| c.check_number == 20));
    }

    #[test]
    fn test_bearer_not_before_present() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        // Set NotBefore on bearer SubjectConfirmationData (forbidden)
        response.assertions[0]
            .subject
            .as_mut()
            .unwrap()
            .subject_confirmations[0]
            .subject_confirmation_data
            .as_mut()
            .unwrap()
            .not_before = Some(now - SignedDuration::from_secs(60));
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 18));
    }

    #[test]
    fn test_in_response_to_mismatch() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.base.in_response_to = Some("_wrong_id".to_string());
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 3));
    }

    #[test]
    fn test_dangling_in_response_to_rejected() {
        // Finding #9 regression: a response that carries InResponseTo but for
        // which we have no outstanding request (tracker miss / expired) must NOT
        // be accepted as an unsolicited response.
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let response = make_valid_response(now); // base.in_response_to = Some(...)
        let params = ValidationParams {
            expected_request_id: None, // tracker found no matching request
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        // Check 3 (response) and/or check 17 (SubjectConfirmation) must fail.
        assert!(
            failures
                .iter()
                .any(|c| c.check_number == 3 || c.check_number == 17),
            "expected dangling InResponseTo to fail; failures: {failures:?}"
        );
    }

    #[test]
    fn test_conditions_without_audience_restriction_rejected() {
        // Finding #15 regression: Conditions present but with no
        // AudienceRestriction must fail check 11 (fail closed for SP validation).
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0]
            .conditions
            .as_mut()
            .unwrap()
            .audience_restrictions = vec![];
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(
            failures.iter().any(|c| c.check_number == 11),
            "expected empty AudienceRestriction to fail check 11; failures: {failures:?}"
        );
    }

    #[test]
    fn test_no_authn_statement() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0].authn_statements.clear();
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 21));
    }

    #[test]
    fn test_relay_state_too_long() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let response = make_valid_response(now);

        // We need a 'static relay_state for the params struct
        // Use a leaked string for testing (acceptable in tests)
        let relay_state: &'static str = Box::leak("a".repeat(100).into_boxed_str());
        let params = ValidationParams {
            relay_state: Some(relay_state),
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 31));
    }

    #[test]
    fn test_relay_state_xss() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let response = make_valid_response(now);

        let relay_state: &'static str =
            Box::leak("javascript:alert(1)".to_string().into_boxed_str());
        let params = ValidationParams {
            relay_state: Some(relay_state),
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 32));
    }

    #[test]
    fn test_recipient_mismatch() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0]
            .subject
            .as_mut()
            .unwrap()
            .subject_confirmations[0]
            .subject_confirmation_data
            .as_mut()
            .unwrap()
            .recipient = Some("https://evil.com/acs".to_string());
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 15));
    }

    #[test]
    fn test_session_expired() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0].authn_statements[0].session_not_on_or_after =
            Some(now - SignedDuration::from_secs(600));
        let params = make_params(now);

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 23));
    }

    #[test]
    fn test_validate_response_simple_ok() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let response = make_valid_response(now);
        let params = make_params(now);

        assert!(validator
            .validate_response_simple(&response, &params)
            .is_ok());
    }

    #[test]
    fn test_validate_response_simple_err() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.base.destination = Some("https://evil.com".to_string());
        let params = make_params(now);

        let err = validator
            .validate_response_simple(&response, &params)
            .unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn test_unsolicited_response() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            allow_unsolicited_responses: true,
            ..SecurityConfig::default()
        };
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        // Remove InResponseTo for unsolicited
        response.base.in_response_to = None;
        response.assertions[0]
            .subject
            .as_mut()
            .unwrap()
            .subject_confirmations[0]
            .subject_confirmation_data
            .as_mut()
            .unwrap()
            .in_response_to = None;

        let params = ValidationParams {
            expected_request_id: None,
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        assert!(result.is_valid(), "Failures: {:?}", result.failures());
    }

    #[test]
    fn unsolicited_response_is_rejected_by_default() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        response.base.in_response_to = None;
        response.assertions[0]
            .subject
            .as_mut()
            .unwrap()
            .subject_confirmations[0]
            .subject_confirmation_data
            .as_mut()
            .unwrap()
            .in_response_to = None;

        let params = ValidationParams {
            expected_request_id: None,
            ..make_params(now)
        };
        let result = validator.validate_response(&response, &params);

        assert!(!result.is_valid());
        assert!(result.failures().iter().any(|check| {
            (check.check_number == 3 || check.check_number == 17)
                && check
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("Unsolicited"))
        }));
    }

    #[test]
    fn replay_entry_covers_the_accepted_clock_skew_window() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            clock_skew_seconds: 180,
            ..SecurityConfig::default()
        };
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        response.assertions[0]
            .conditions
            .as_mut()
            .unwrap()
            .not_on_or_after = Some(now - SignedDuration::from_secs(1));
        let params = make_params(now);

        let first = validator.validate_response(&response, &params);
        assert!(first.is_valid(), "Failures: {:?}", first.failures());
        let second = validator.validate_response(&response, &params);
        assert!(second
            .failures()
            .iter()
            .any(|check| check.check_number == 20));
    }

    #[test]
    fn replay_fallback_covers_future_issue_instant_age_window() {
        let now = Timestamp::now();
        let issue_instant = now + SignedDuration::from_secs(30);
        let config = SecurityConfig {
            require_signed_assertions: false,
            max_assertion_age_seconds: 60,
            ..SecurityConfig::default()
        };
        let replay_cache = RecordingReplayCache::default();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        let assertion = &mut response.assertions[0];
        assertion.issue_instant = issue_instant;
        assertion.conditions.as_mut().unwrap().not_on_or_after = None;
        let params = make_params(now);
        let mut result = ValidationResult::new();

        validator.check_replay(assertion, &params, &mut result);

        assert!(result.is_valid());
        assert_eq!(
            *replay_cache.expiry.lock().unwrap(),
            Some(issue_instant + SignedDuration::from_secs(61))
        );
    }

    #[test]
    fn replay_conditions_expiry_is_capped_by_assertion_age() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            clock_skew_seconds: 180,
            max_assertion_age_seconds: 60,
            ..SecurityConfig::default()
        };
        let replay_cache = RecordingReplayCache::default();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        let assertion = &mut response.assertions[0];
        assertion.conditions.as_mut().unwrap().not_on_or_after = Some(Timestamp::MAX);
        let params = make_params(now);
        let mut result = ValidationResult::new();

        validator.check_replay(assertion, &params, &mut result);

        assert!(result.is_valid());
        assert_eq!(
            *replay_cache.expiry.lock().unwrap(),
            Some(now + SignedDuration::from_secs(61))
        );
    }

    #[test]
    fn replay_long_finite_conditions_expiry_is_capped_by_assertion_age() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            clock_skew_seconds: 180,
            max_assertion_age_seconds: 60,
            ..SecurityConfig::default()
        };
        let replay_cache = RecordingReplayCache::default();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        let assertion = &mut response.assertions[0];
        assertion.conditions.as_mut().unwrap().not_on_or_after =
            Some(now + SignedDuration::from_hours(24 * 365));
        let params = make_params(now);
        let mut result = ValidationResult::new();

        validator.check_replay(assertion, &params, &mut result);

        assert!(result.is_valid());
        assert_eq!(
            *replay_cache.expiry.lock().unwrap(),
            Some(now + SignedDuration::from_secs(61))
        );
    }

    #[test]
    fn replay_age_cap_uses_the_assertions_actual_issue_instant() {
        let now = Timestamp::now();
        let issue_instant = now - SignedDuration::from_secs(59);
        let config = SecurityConfig {
            require_signed_assertions: false,
            max_assertion_age_seconds: 60,
            ..SecurityConfig::default()
        };
        let replay_cache = RecordingReplayCache::default();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        let assertion = &mut response.assertions[0];
        assertion.issue_instant = issue_instant;
        assertion.conditions.as_mut().unwrap().not_on_or_after =
            Some(now + SignedDuration::from_hours(24 * 365));
        let params = make_params(now);
        let mut result = ValidationResult::new();

        validator.check_replay(assertion, &params, &mut result);

        assert!(result.is_valid());
        assert_eq!(
            *replay_cache.expiry.lock().unwrap(),
            Some(issue_instant + SignedDuration::from_secs(61))
        );
    }

    #[test]
    fn replay_short_conditions_expiry_remains_authoritative() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            clock_skew_seconds: 5,
            max_assertion_age_seconds: 300,
            ..SecurityConfig::default()
        };
        let replay_cache = RecordingReplayCache::default();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        let assertion = &mut response.assertions[0];
        assertion.conditions.as_mut().unwrap().not_on_or_after =
            Some(now + SignedDuration::from_secs(10));
        let params = make_params(now);
        let mut result = ValidationResult::new();

        validator.check_replay(assertion, &params, &mut result);

        assert!(result.is_valid());
        assert_eq!(
            *replay_cache.expiry.lock().unwrap(),
            Some(now + SignedDuration::from_secs(15))
        );
    }

    #[test]
    fn rejected_far_future_assertion_cannot_pin_replay_state_indefinitely() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            clock_skew_seconds: 180,
            max_assertion_age_seconds: 60,
            ..SecurityConfig::default()
        };
        let replay_cache = RecordingReplayCache::default();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        let assertion = &mut response.assertions[0];
        assertion.issue_instant = Timestamp::MAX;
        assertion.conditions.as_mut().unwrap().not_on_or_after = None;
        let params = make_params(now);
        let mut result = ValidationResult::new();

        validator.check_replay(assertion, &params, &mut result);

        assert!(result.is_valid());
        assert_eq!(
            *replay_cache.expiry.lock().unwrap(),
            Some(now + SignedDuration::from_secs(241))
        );
        assert!(
            !validator
                .check_assertion_age(assertion.issue_instant, now)
                .passed
        );
    }

    #[test]
    fn test_address_check_enabled() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            check_client_address: true,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.assertions[0]
            .subject
            .as_mut()
            .unwrap()
            .subject_confirmations[0]
            .subject_confirmation_data
            .as_mut()
            .unwrap()
            .address = Some("10.0.0.1".to_string());

        let params = ValidationParams {
            client_address: Some("10.0.0.2"),
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 19));
    }

    #[test]
    fn test_ds_object_in_response_signature() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            ..SecurityConfig::default()
        };
        let validator = AssertionValidator::new(&config);
        let mut response = make_valid_response(now);
        response.base.has_signature = true;

        let sig_xml = r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Object>evil</ds:Object></ds:Signature>"#;
        let params = ValidationParams {
            response_signature_xml: Some(sig_xml),
            response_signature_verified: Some(true),
            ..make_params(now)
        };

        let result = validator.validate_response(&response, &params);
        let failures = result.failures();
        assert!(failures.iter().any(|c| c.check_number == 7));
    }

    #[test]
    fn test_assertion_age_check() {
        let now = Timestamp::now();
        let config = SecurityConfig::default();
        let validator = AssertionValidator::new(&config);

        let recent = now - SignedDuration::from_secs(60);
        assert!(validator.check_assertion_age(recent, now).passed);

        let old = now - SignedDuration::from_secs(600);
        assert!(!validator.check_assertion_age(old, now).passed);

        let within_skew = now + SignedDuration::from_secs(120);
        assert!(validator.check_assertion_age(within_skew, now).passed);

        let beyond_skew = now + SignedDuration::from_secs(181);
        assert!(!validator.check_assertion_age(beyond_skew, now).passed);
    }

    /// Verifies that response validation executes and reports assertion-age check 35.
    #[test]
    fn test_assertion_age_is_enforced_during_response_validation() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            max_assertion_age_seconds: 60,
            ..SecurityConfig::default()
        };
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config).with_replay_cache(&replay_cache);
        let mut response = make_valid_response(now);
        response.assertions[0].issue_instant = now - SignedDuration::from_mins(2);
        let result = validator.validate_response(&response, &make_params(now));
        assert!(result
            .failures()
            .iter()
            .any(|check| check.check_number == 35));
    }

    /// Verifies persistent-ID uniqueness is keyed by an application principal.
    #[test]
    fn persistent_id_uses_independent_application_principal() {
        let now = Timestamp::now();
        let config = SecurityConfig {
            require_signed_assertions: false,
            enforce_persistent_id_uniqueness: true,
            ..SecurityConfig::default()
        };
        let store = InMemoryPersistentIdStore::new();
        store
            .check_and_record("_persistent", "https://sp.example.com", "alice")
            .unwrap();
        let replay_cache = InMemoryReplayCache::new();
        let validator = AssertionValidator::new(&config)
            .with_replay_cache(&replay_cache)
            .with_persistent_id_store(&store, "bob");
        let mut response = make_valid_response(now);
        let NameIdOrEncryptedId::NameId(name_id) = response.assertions[0]
            .subject
            .as_mut()
            .unwrap()
            .name_id
            .as_mut()
            .unwrap()
        else {
            panic!("expected cleartext NameID")
        };
        name_id.value = "_persistent".into();
        name_id.format = Some(NAMEID_PERSISTENT.into());

        let result = validator.validate_response(&response, &make_params(now));
        assert!(result
            .failures()
            .iter()
            .any(|check| check.check_number == 26));
    }
}
