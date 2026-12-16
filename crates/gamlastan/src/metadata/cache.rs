// SAML 2.0 Metadata - Caching
//
// Per saml-metadata-2.0-os Section 4.3 (with E94 corrections)
//
// E94: Cache staleness != validity.
// - cacheDuration controls re-fetch timing.
// - validUntil controls metadata validity.
// - Stale metadata (past cacheDuration but before validUntil) remains valid and MAY be used.
// - Invalid metadata (past validUntil) MUST NOT be used.
//
// E76: For nested elements, smaller value takes precedence.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;

use super::types::entity_descriptor::EntityDescriptor;

/// Cached metadata entry, tracking fetch time and metadata.
///
/// Separates cache staleness from validity per E94.
#[derive(Debug, Clone)]
pub struct CachedMetadata {
    /// The metadata itself.
    pub metadata: EntityDescriptor,
    /// When the metadata was fetched.
    pub fetched_at: Timestamp,
    /// The cache duration, if specified.
    pub cache_duration: Option<Duration>,
    /// The valid-until datetime, if specified.
    pub valid_until: Option<Timestamp>,
}

impl CachedMetadata {
    /// Create a new cached metadata entry.
    pub fn new(
        metadata: EntityDescriptor,
        fetched_at: Timestamp,
        cache_duration: Option<Duration>,
        valid_until: Option<Timestamp>,
    ) -> Self {
        CachedMetadata {
            metadata,
            fetched_at,
            cache_duration,
            valid_until,
        }
    }

    /// Check if the cached metadata is stale (past cacheDuration) per E94.
    ///
    /// Stale metadata MAY still be used if it is valid (validUntil not reached).
    pub fn is_cache_stale(&self, now: Timestamp) -> bool {
        if let Some(duration) = self.cache_duration {
            match self.fetched_at.checked_add(duration) {
                Ok(stale_at) => now >= stale_at,
                Err(_) => false,
            }
        } else {
            // No cacheDuration => never stale based on duration alone
            false
        }
    }

    /// Check if the metadata is valid (not past validUntil) per E94.
    ///
    /// Invalid metadata MUST NOT be used.
    pub fn is_valid(&self, now: Timestamp) -> bool {
        if let Some(valid_until) = self.valid_until {
            now < valid_until
        } else {
            // No validUntil => metadata remains valid indefinitely
            true
        }
    }

    /// Check if the metadata should be refreshed.
    ///
    /// Returns true if either stale or invalid.
    pub fn should_refresh(&self, now: Timestamp) -> bool {
        self.is_cache_stale(now) || !self.is_valid(now)
    }
}

/// Trait for metadata storage backends.
pub trait MetadataStore {
    /// Get cached metadata for an entity ID.
    fn get(&self, entity_id: &str) -> Option<&CachedMetadata>;

    /// Store metadata for an entity ID.
    fn put(&mut self, entity_id: String, metadata: CachedMetadata);

    /// Remove metadata for an entity ID.
    fn remove(&mut self, entity_id: &str) -> Option<CachedMetadata>;

    /// Remove all expired metadata.
    fn purge_expired(&mut self, now: Timestamp);
}

/// In-memory metadata cache.
///
/// Entries are stored behind [`Arc`] so callers that only read cached
/// metadata (such as [`get_shared`](Self::get_shared) and MDQ warm hits) can
/// clone a reference-counted handle in O(1) instead of deep-cloning the entire
/// [`EntityDescriptor`] tree (endpoints, certificates, and extensions) on every
/// lookup.
#[derive(Debug, Default)]
pub struct MetadataCache {
    entries: HashMap<String, Arc<CachedMetadata>>,
}

impl MetadataCache {
    /// Create a new empty metadata cache.
    pub fn new() -> Self {
        MetadataCache {
            entries: HashMap::new(),
        }
    }

    /// Get the number of cached entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return a shared [`Arc`] handle to cached metadata for `entity_id`
    /// without cloning the underlying [`EntityDescriptor`].
    ///
    /// Prefer this over cloning the `&CachedMetadata` returned by
    /// [`MetadataStore::get`] on hot read paths so lookup cost stays O(1)
    /// regardless of how many endpoints or certificates the entity carries.
    pub fn get_shared(&self, entity_id: &str) -> Option<Arc<CachedMetadata>> {
        self.entries.get(entity_id).map(Arc::clone)
    }

    /// Store a pre-wrapped shared metadata snapshot for `entity_id`.
    ///
    /// Allows callers that already hold an `Arc<CachedMetadata>` (for example
    /// to return one handle to the requester while caching another) to insert
    /// without allocating a second copy.
    pub fn put_shared(&mut self, entity_id: String, metadata: Arc<CachedMetadata>) {
        self.entries.insert(entity_id, metadata);
    }

    /// Store an entry while enforcing a hard `capacity` at time `now`.
    ///
    /// Expired entries are removed first; if the cache is still full, the entry
    /// with the oldest fetch timestamp is evicted. Updating an existing entity
    /// does not evict another entry. A zero capacity disables caching.
    pub fn put_bounded(
        &mut self,
        entity_id: String,
        metadata: CachedMetadata,
        capacity: usize,
        now: Timestamp,
    ) {
        self.put_bounded_shared(entity_id, Arc::new(metadata), capacity, now);
    }

    /// Store a shared [`Arc<CachedMetadata>`] snapshot while enforcing a hard
    /// `capacity` at time `now`.
    ///
    /// Follows the exact same expiration and oldest-fetch eviction rules as
    /// [`put_bounded`](Self::put_bounded), while avoiding an extra clone when
    /// the caller also needs an `Arc<CachedMetadata>` handle for the current
    /// request.
    pub fn put_bounded_shared(
        &mut self,
        entity_id: String,
        metadata: Arc<CachedMetadata>,
        capacity: usize,
        now: Timestamp,
    ) {
        self.purge_expired(now);
        if capacity == 0 {
            return;
        }
        if !self.entries.contains_key(&entity_id) && self.entries.len() >= capacity {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, cached)| cached.fetched_at)
                .map(|(id, _)| id.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(entity_id, metadata);
    }
}

impl MetadataStore for MetadataCache {
    fn get(&self, entity_id: &str) -> Option<&CachedMetadata> {
        self.entries.get(entity_id).map(Arc::as_ref)
    }

    fn put(&mut self, entity_id: String, metadata: CachedMetadata) {
        self.entries.insert(entity_id, Arc::new(metadata));
    }

    fn remove(&mut self, entity_id: &str) -> Option<CachedMetadata> {
        // Unwrap in-place when no external `Arc` reader still holds this
        // snapshot; otherwise clone so existing shared readers remain valid.
        self.entries.remove(entity_id).map(Arc::unwrap_or_clone)
    }

    fn purge_expired(&mut self, now: Timestamp) {
        self.entries.retain(|_, cached| cached.is_valid(now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::types::entity_descriptor::{EntityDescriptor, EntityRoles};

    fn utc_ts(year: i16, month: i8, day: i8, hour: i8, minute: i8, second: i8) -> Timestamp {
        jiff::tz::Offset::UTC
            .to_timestamp(jiff::civil::date(year, month, day).at(hour, minute, second, 0))
            .unwrap()
    }

    fn dummy_entity(entity_id: &str) -> EntityDescriptor {
        EntityDescriptor {
            entity_id: entity_id.to_string(),
            id: None,
            valid_until: None,
            cache_duration: None,
            has_signature: false,
            extensions: None,
            roles: EntityRoles::Roles {
                idp_sso: vec![],
                sp_sso: vec![],
                authn_authority: vec![],
                attr_authority: vec![],
                pdp: vec![],
            },
            organization: None,
            contact_persons: vec![],
            additional_metadata_locations: vec![],
        }
    }

    #[test]
    fn test_cache_stale_not_invalid() {
        // E94: stale but still valid metadata
        let fetched_at = utc_ts(2025, 1, 1, 0, 0, 0);
        let valid_until = utc_ts(2025, 12, 31, 0, 0, 0);
        let cache_duration = Duration::from_secs(3600); // 1 hour

        let cached = CachedMetadata::new(
            dummy_entity("https://example.com"),
            fetched_at,
            Some(cache_duration),
            Some(valid_until),
        );

        // 2 hours after fetch: stale but valid
        let now = utc_ts(2025, 1, 1, 2, 0, 0);
        assert!(cached.is_cache_stale(now));
        assert!(cached.is_valid(now));
        assert!(cached.should_refresh(now));
    }

    /// Verifies deterministic eviction of the oldest fetched cache entry.
    #[test]
    fn bounded_cache_evicts_oldest_entry() {
        let first = utc_ts(2025, 1, 1, 0, 0, 0);
        let second = utc_ts(2025, 1, 1, 0, 1, 0);
        let mut cache = MetadataCache::new();
        cache.put_bounded(
            "first".into(),
            CachedMetadata::new(dummy_entity("first"), first, None, None),
            1,
            first,
        );
        cache.put_bounded(
            "second".into(),
            CachedMetadata::new(dummy_entity("second"), second, None, None),
            1,
            second,
        );
        assert!(cache.get("first").is_none());
        assert!(cache.get("second").is_some());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_cache_not_stale_not_invalid() {
        let fetched_at = utc_ts(2025, 1, 1, 0, 0, 0);
        let valid_until = utc_ts(2025, 12, 31, 0, 0, 0);
        let cache_duration = Duration::from_secs(3600);

        let cached = CachedMetadata::new(
            dummy_entity("https://example.com"),
            fetched_at,
            Some(cache_duration),
            Some(valid_until),
        );

        // 30 minutes after fetch: not stale, valid
        let now = utc_ts(2025, 1, 1, 0, 30, 0);
        assert!(!cached.is_cache_stale(now));
        assert!(cached.is_valid(now));
        assert!(!cached.should_refresh(now));
    }

    #[test]
    fn test_cache_invalid() {
        let fetched_at = utc_ts(2025, 1, 1, 0, 0, 0);
        let valid_until = utc_ts(2025, 6, 1, 0, 0, 0);

        let cached = CachedMetadata::new(
            dummy_entity("https://example.com"),
            fetched_at,
            None,
            Some(valid_until),
        );

        // After validUntil: invalid, MUST NOT be used
        let now = utc_ts(2025, 7, 1, 0, 0, 0);
        assert!(!cached.is_cache_stale(now)); // no cache duration => not stale
        assert!(!cached.is_valid(now)); // past validUntil => invalid
    }

    #[test]
    fn test_cache_no_expiry() {
        let fetched_at = utc_ts(2025, 1, 1, 0, 0, 0);

        let cached =
            CachedMetadata::new(dummy_entity("https://example.com"), fetched_at, None, None);

        let now = utc_ts(2030, 1, 1, 0, 0, 0);
        assert!(!cached.is_cache_stale(now));
        assert!(cached.is_valid(now));
    }

    #[test]
    fn test_metadata_cache_basic() {
        let mut cache = MetadataCache::new();
        assert!(cache.is_empty());

        let now = Timestamp::now();
        cache.put(
            "https://example.com".to_string(),
            CachedMetadata::new(dummy_entity("https://example.com"), now, None, None),
        );
        assert_eq!(cache.len(), 1);
        assert!(cache.get("https://example.com").is_some());
        assert!(cache.get("https://other.com").is_none());
    }

    #[test]
    fn test_metadata_cache_purge() {
        let mut cache = MetadataCache::new();
        let now = utc_ts(2025, 6, 1, 0, 0, 0);

        // Entity 1: valid
        let valid = utc_ts(2025, 12, 31, 0, 0, 0);
        cache.put(
            "valid".to_string(),
            CachedMetadata::new(dummy_entity("valid"), now, None, Some(valid)),
        );

        // Entity 2: expired
        let expired = utc_ts(2025, 1, 1, 0, 0, 0);
        cache.put(
            "expired".to_string(),
            CachedMetadata::new(dummy_entity("expired"), now, None, Some(expired)),
        );

        assert_eq!(cache.len(), 2);
        cache.purge_expired(now);
        assert_eq!(cache.len(), 1);
        assert!(cache.get("valid").is_some());
        assert!(cache.get("expired").is_none());
    }

    /// Verify that `get_shared` and `put_bounded_shared` return the exact same
    /// `Arc<CachedMetadata>` allocation across warm hits (zero deep-cloning of
    /// `EntityDescriptor`), and that `MetadataStore::remove` remains safe when
    /// an external reader still holds an earlier shared snapshot.
    #[test]
    fn shared_accessors_reuse_arc_without_cloning_descriptor() {
        let now = utc_ts(2025, 6, 1, 0, 0, 0);
        let mut cache = MetadataCache::new();
        let entry = Arc::new(CachedMetadata::new(
            dummy_entity("https://idp.example.com"),
            now,
            Some(Duration::from_secs(3600)),
            None,
        ));
        cache.put_bounded_shared(
            "https://idp.example.com".to_string(),
            Arc::clone(&entry),
            4,
            now,
        );

        // Pointer equality proves warm lookups increment the Arc refcount
        // rather than cloning the descriptor tree.
        let first = cache.get_shared("https://idp.example.com").unwrap();
        let second = cache.get_shared("https://idp.example.com").unwrap();
        assert!(Arc::ptr_eq(&entry, &first));
        assert!(Arc::ptr_eq(&first, &second));

        // Removing while an external Arc exists must clone-on-unwrap for the
        // remover so in-flight readers holding `first` stay valid.
        let removed = cache.remove("https://idp.example.com").unwrap();
        assert_eq!(removed.metadata.entity_id, "https://idp.example.com");
        assert_eq!(first.metadata.entity_id, "https://idp.example.com");
    }
}
