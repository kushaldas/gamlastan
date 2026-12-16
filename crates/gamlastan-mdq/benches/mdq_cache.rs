//! Dependency-free benchmark harness for `gamlastan-mdq` cache lookups and
//! aggregate metadata selection.
//!
//! Why this harness exists alongside `saml_pipeline`:
//! - `owned` vs. `shared` isolates warm-cache lookup overhead across realistic
//!   entity sizes (4, 64, and 256 endpoints), quantifying the cost of cloning
//!   `EntityDescriptor` vs. incrementing an `Arc<CachedMetadata>` refcount.
//! - `aggregate-file` measures cold static-file selection from a large real-world
//!   federation aggregate (e.g. 95 MB eduGAIN) into a single target entity.
//!
//! Run with no arguments or `--self-test` for correctness smoke checks.

use std::error::Error;
use std::fmt::Write as _;
use std::future::Future;
use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use gamlastan::crypto::digest;
use gamlastan_mdq::{MdqClient, MdqError, MetadataFetcher, RequiredRole};
use jiff::Timestamp;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Fixed synthetic entityID used by the warm-cache benchmarks so input bytes
/// and SHA-256 digests stay reproducible across A/B runs.
const ENTITY_ID: &str = "https://idp.example.test/saml";
/// Warmup lookups executed before starting the timer so cache population,
/// allocator caches, and branch predictors settle first.
const WARMUP: usize = 100;

/// In-memory [`MetadataFetcher`] that serves a fixed XML buffer and counts
/// fetches so benchmarks can assert that warm loops never trigger network I/O
/// or cache misses.
#[derive(Clone)]
struct SingleFetchMock {
    body: Bytes,
    calls: Arc<AtomicUsize>,
}

impl MetadataFetcher for SingleFetchMock {
    fn fetch(
        &self,
        _url: &str,
    ) -> impl Future<Output = std::result::Result<Bytes, MdqError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let body = self.body.clone();
        async move { Ok(body) }
    }
}

/// Generate a valid `EntityDescriptor` containing `endpoints`
/// `SingleSignOnService` entries so benchmarks can sweep descriptor size from
/// minimal IdPs (4 endpoints) to large multi-tenant entities (256 endpoints).
fn generate_idp_metadata(endpoints: usize) -> String {
    let mut xml = String::with_capacity(endpoints * 130 + 300);
    let _ = write!(
        xml,
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{ENTITY_ID}" validUntil="2030-01-01T00:00:00Z" cacheDuration="PT1H"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#
    );
    for i in 0..endpoints {
        let _ = write!(
            xml,
            r#"<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso/{i}"/>"#
        );
    }
    xml.push_str("</md:IDPSSODescriptor></md:EntityDescriptor>");
    xml
}

/// Compute lowercase hex SHA-256 over the generated fixture bytes so paired
/// baseline/candidate runs can prove they benchmarked byte-identical inputs.
fn sha256_hex(bytes: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(64);
    for b in digest::sha256(bytes)? {
        write!(out, "{b:02x}")?;
    }
    Ok(out)
}

/// Deterministic clock fixed well before the synthetic `validUntil` so cache
/// entries remain fresh for the entire timed loop regardless of wall clock.
fn fixed_clock() -> Timestamp {
    "2026-06-01T00:00:00Z".parse().unwrap()
}

/// Measure warm-cache owned [`MdqClient::get`] lookups, which deep-clone the
/// cached `EntityDescriptor` on every hit.
fn measure_owned(endpoints: usize, iterations: usize) -> Result<()> {
    if iterations == 0 {
        return Err("iterations must be > 0".into());
    }
    let xml = generate_idp_metadata(endpoints);
    let hash = sha256_hex(xml.as_bytes())?;
    let calls = Arc::new(AtomicUsize::new(0));
    let mock = SingleFetchMock {
        body: Bytes::from(xml.as_bytes().to_vec()),
        calls: Arc::clone(&calls),
    };
    let client = MdqClient::with_fetcher("https://mdq.example.test/", mock)
        .require_role(RequiredRole::Idp)
        .allow_unverified()
        .with_clock(fixed_clock);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let first = client.get(ENTITY_ID).await?;
        assert_eq!(first.entity_id, ENTITY_ID);
        assert_eq!(
            first.idp_sso_descriptors()[0].single_sign_on_services.len(),
            endpoints
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        for _ in 0..WARMUP {
            black_box(client.get(black_box(ENTITY_ID)).await?);
        }
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(client.get(black_box(ENTITY_ID)).await?);
        }
        let elapsed = start.elapsed();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        println!("mode,endpoints,bytes,iterations,warmup,elapsed_ns,ns_per_op,sha256");
        println!(
            "owned,{endpoints},{},{iterations},{WARMUP},{},{:.1},{hash}",
            xml.len(),
            elapsed.as_nanos(),
            elapsed.as_nanos() as f64 / iterations as f64
        );
        Ok::<(), Box<dyn Error>>(())
    })
}

/// Measure warm-cache shared [`Arc<CachedMetadata>`] lookups (`get_shared`),
/// isolating the O(1) refcount-increment path from full `EntityDescriptor`
/// deep clones.
fn measure_shared(endpoints: usize, iterations: usize) -> Result<()> {
    if iterations == 0 {
        return Err("iterations must be > 0".into());
    }
    let xml = generate_idp_metadata(endpoints);
    let hash = sha256_hex(xml.as_bytes())?;
    let calls = Arc::new(AtomicUsize::new(0));
    let client = MdqClient::with_fetcher(
        "https://mdq.example.test/",
        SingleFetchMock {
            body: Bytes::from(xml.as_bytes().to_vec()),
            calls: Arc::clone(&calls),
        },
    )
    .require_role(RequiredRole::Idp)
    .allow_unverified()
    .with_clock(fixed_clock);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let first = client.get_shared(ENTITY_ID).await?;
        assert_eq!(first.metadata.entity_id, ENTITY_ID);
        for _ in 0..WARMUP {
            let hit = black_box(client.get_shared(black_box(ENTITY_ID)).await?);
            assert!(Arc::ptr_eq(&first, &hit));
        }
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(client.get_shared(black_box(ENTITY_ID)).await?);
        }
        let elapsed = start.elapsed();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        println!("mode,endpoints,bytes,iterations,warmup,elapsed_ns,ns_per_op,sha256");
        println!(
            "shared,{endpoints},{},{iterations},{WARMUP},{},{:.1},{hash}",
            xml.len(),
            elapsed.as_nanos(),
            elapsed.as_nanos() as f64 / iterations as f64
        );
        Ok::<(), Box<dyn Error>>(())
    })
}

/// Measure cold static-file loading and single-entity selection from an
/// external federation aggregate file (including disk read, `parse_secure_metadata`,
/// compact-DOM entity lookup, and deserialization of the selected entity).
fn measure_aggregate_file(path: &Path, entity_id: &str, iterations: usize) -> Result<()> {
    if iterations == 0 {
        return Err("iterations must be > 0".into());
    }
    let bytes = std::fs::metadata(path)?.len();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Warmup once
    {
        let client = MdqClient::new("https://unused.example.test/")
            .allow_unverified()
            .with_clock(fixed_clock)
            .into_static_file(path, entity_id)?;
        let ed = rt.block_on(client.get(entity_id))?;
        assert_eq!(ed.entity_id, entity_id);
    }
    let start = Instant::now();
    for _ in 0..iterations {
        let client = MdqClient::new("https://unused.example.test/")
            .allow_unverified()
            .with_clock(fixed_clock)
            .into_static_file(black_box(path), black_box(entity_id))?;
        black_box(client);
    }
    let elapsed = start.elapsed();
    println!("mode,bytes,iterations,elapsed_ns,ns_per_op");
    println!(
        "aggregate-file,{bytes},{iterations},{},{:.1}",
        elapsed.as_nanos(),
        elapsed.as_nanos() as f64 / iterations as f64
    );
    Ok(())
}

/// Run fast correctness smoke checks covering both `owned` and `shared` cache
/// paths so `cargo test -p gamlastan-mdq --bench mdq_cache -- --self-test`
/// guards against regressions in CI.
fn self_test() -> Result<()> {
    measure_owned(4, 10)?;
    measure_owned(64, 5)?;
    measure_shared(4, 10)?;
    measure_shared(64, 5)?;
    println!("mdq_cache smoke checks passed");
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
        [mode, endpoints, iterations] if mode == "owned" => {
            measure_owned(endpoints.parse()?, iterations.parse()?)
        }
        [mode, endpoints, iterations] if mode == "shared" => {
            measure_shared(endpoints.parse()?, iterations.parse()?)
        }
        [mode, file, entity_id, iterations] if mode == "aggregate-file" => {
            measure_aggregate_file(Path::new(file), entity_id, iterations.parse()?)
        }
        _ => Err(
            "usage: mdq_cache [--self-test | owned ENDPOINTS ITERATIONS | shared ENDPOINTS ITERATIONS | aggregate-file FILE ENTITY_ID ITERATIONS]"
                .into(),
        ),
    }
}
