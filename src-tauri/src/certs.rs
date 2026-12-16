// Shared TLS certificate loading, Local Root CA management, X.509 hygiene
// checks, and stream buffering utilities used by both the Signature Bridge
// (bridge.rs) and the XMPP server (prosody.rs).

use base64::Engine as _;
use chrono::{Datelike, TimeZone, Timelike, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{self, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------------------
// ReadBuffered — replays a chunk of already-read bytes before delegating to
// the inner TLS stream.  Lets us inspect the first plaintext bytes of a TLS
// connection (e.g. OPTIONS vs WebSocket upgrade, or WebSocket vs raw XMPP)
// without consuming them.
// ---------------------------------------------------------------------------
pub struct ReadBuffered<S> {
    inner: S,
    buffer: Vec<u8>,
    pos: usize,
}

impl<S> ReadBuffered<S> {
    pub fn new(inner: S, buffer: Vec<u8>) -> Self {
        Self {
            inner,
            buffer,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ReadBuffered<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.buffer.len() {
            let n = std::cmp::min(buf.remaining(), this.buffer.len() - this.pos);
            buf.put_slice(&this.buffer[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ReadBuffered<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// TLS asset resolution (SEC-002)
//
// SEC-002 was a Critical finding: the release Mach-O/PE binary embedded the
// production TLS private key via `include_bytes!`, making it trivially
// extractable with `strings`. That is structurally impossible here — this
// module contains **no `include_bytes!`, no `include_str!`, and no bundled
// key material of any kind**.
//
// Strategy, in priority order:
//
//   1. Operator-provisioned domain certificates:
//      `{app_local_data_dir}/certs/production.crt` + `production.key`.
//      BOTH files must be present and parseable (fail-closed on incomplete or
//      corrupt pairs). If the leaf certificate is expired (`now >= notAfter`),
//      log a warning and fall through cleanly to (2) or (3) rather than
//      serving an expired certificate.
//   2. Per-device Local Root CA (`LocalCaManager`):
//      `{app_local_data_dir}/certs/local_ca.crt` + `local_ca.key` (`0600` on
//      Unix), generated strictly on explicit user opt-in (`provision_local_ca`).
//      When present and valid, mints an **in-memory ephemeral leaf** (24h TTL,
//      ECDSA P-256, SANs: `home.iyou.me`, `localhost`, `127.0.0.1`, `::1`)
//      rotated on every launch. The leaf private key is never written to disk.
//   3. Zero-disk ephemeral self-signed local authority (default fallback):
//      generated in-memory via `rcgen` (24h TTL, SANs: `home.iyou.me`,
//      `localhost`, `127.0.0.1`, `::1`). Never persisted to disk.
// ---------------------------------------------------------------------------

/// File names resolved inside the runtime certificate directory.
pub const RUNTIME_CERT_FILE: &str = "production.crt";
pub const RUNTIME_KEY_FILE: &str = "production.key";
pub const LOCAL_CA_CERT_FILE: &str = "local_ca.crt";
pub const LOCAL_CA_KEY_FILE: &str = "local_ca.key";
pub const LOCAL_CA_COMMON_NAME: &str = "iyou_home Local Enclave CA";

/// Default ephemeral leaf certificate validity (24 hours).
pub const EPHEMERAL_LEAF_TTL_SECS: i64 = 24 * 60 * 60;
/// Clock skew cushion applied to `notBefore` (5 minutes).
const NOT_BEFORE_SKEW_SECS: i64 = 5 * 60;
/// Local Root CA validity (10 years).
const LOCAL_CA_TTL_SECS: i64 = 10 * 365 * 24 * 60 * 60;
/// Renewal window threshold for operator-provisioned `production.crt` (20 days).
pub const OTA_CERT_RENEWAL_THRESHOLD_SECS: u64 = 20 * 24 * 3600;
/// Default over-the-air certificate bundle endpoint.
pub const DEFAULT_OTA_CERT_BUNDLE_URL: &str = "https://iyou.me/api/v1/enclave/cert-bundle/";
/// Background OTA check interval while unlocked (7 days).
pub const OTA_CERT_BACKGROUND_CHECK_INTERVAL_SECS: u64 = 7 * 24 * 3600;
/// Minisign public key from `src-tauri/tauri.conf.json` (key ID `A4A90C6E8E5ED7EA`).
pub const OTA_MINISIGN_PUBKEY_B64: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEE0QTkwQzZFOEU1RUQ3RUEKUldUcTExNk9iZ3lwcENEMklpVlRVLzJFTTBRQlhxcUgvdlEva0FVUUpTVUpSSEdkckR4ZzdVRmcK";

/// Over-the-air certificate bundle payload fetched from `ota_cert_bundle_url`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtaCertBundlePayload {
    pub cert_pem: String,
    pub key_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minisign_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
}

/// Build a rustls `TlsAcceptor` using the ring crypto provider and strict
/// single-cert verification.
pub fn build_tls_acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<TlsAcceptor>, String> {
    let config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol configuration failed: {}", e))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| format!("TLS certificate/key rejected by rustls: {}", e))?;
    Ok(Arc::new(TlsAcceptor::from(Arc::new(config))))
}

/// Thread-safe reloadable TLS acceptor registry managed in Tauri state and
/// shared by both SigBridge (`:9001`) and Prosody XMPP (`:5222`).
///
/// Each incoming TCP connection clones the current `Arc<TlsAcceptor>`, so
/// calling `reload_from_dir` / `reload_live_tls` takes effect immediately for
/// all subsequent handshakes without restarting listeners or dropping active
/// sockets.
#[derive(Clone, Default)]
pub struct LiveTlsState {
    acceptor: Arc<RwLock<Option<Arc<TlsAcceptor>>>>,
}

impl LiveTlsState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current(&self) -> Option<Arc<TlsAcceptor>> {
        self.acceptor.read().ok().and_then(|g| g.clone())
    }

    /// Return the currently loaded `TlsAcceptor`, or resolve from `cert_dir`
    /// on first use.
    pub fn get_or_init(&self, cert_dir: &Path) -> Result<Arc<TlsAcceptor>, String> {
        if let Some(existing) = self.current() {
            return Ok(existing);
        }
        let (certs, key) = resolve_tls_assets(cert_dir)?;
        let built = build_tls_acceptor(certs, key)?;
        if let Ok(mut guard) = self.acceptor.write() {
            *guard = Some(built.clone());
        }
        Ok(built)
    }

    /// Re-resolve TLS assets from `cert_dir`, build a new `TlsAcceptor`,
    /// atomically swap it into place (updating `ACTIVE_LEAF_SNAPSHOTS` so
    /// `BRIDGE_HELLO` `cert_spki_sha256` immediately reflects the new leaf),
    /// and return the refreshed `TlsStatus`.
    pub fn reload_from_dir(&self, cert_dir: &Path) -> Result<TlsStatus, String> {
        let (certs, key) = resolve_tls_assets(cert_dir)?;
        let built = build_tls_acceptor(certs, key)?;
        if let Ok(mut guard) = self.acceptor.write() {
            *guard = Some(built);
        }
        clear_ota_warning(cert_dir);
        Ok(check_tls_status_in_dir(cert_dir))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TlsStatus {
    pub is_production_cert: bool,
    pub domain: String,
    pub cert_path: String,
    /// `"production" | "local_ca_ephemeral" | "ephemeral_untrusted"`
    pub cert_mode: String,
    /// RFC 3339 expiration timestamp of the active leaf certificate (when known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Unix epoch expiration timestamp of the active leaf certificate (when known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    /// True if an on-disk certificate (`production.crt` or `local_ca.crt`) is expired.
    #[serde(default)]
    pub is_expired: bool,
    /// Lowercase hex SHA-256 digest of the active leaf certificate's SubjectPublicKeyInfo (DER).
    #[serde(default)]
    pub spki_sha256: String,
    /// Optional operator warning (expired production cert, loose key permissions, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocalCaActionResult {
    pub status: String,
    pub ca_cert_path: String,
    pub spki_sha256: String,
    pub trust_store_installed: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_instructions: Option<String>,
    pub tls_status: TlsStatus,
}

#[derive(Debug, Clone, PartialEq)]
pub struct X509Metadata {
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub expires_at_rfc3339: String,
    pub spki_der: Vec<u8>,
    pub spki_sha256: String,
    pub san_dns: Vec<String>,
    pub san_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
struct ActiveLeafSnapshot {
    cert_mode: String,
    expires_at: String,
    expires_at_unix: i64,
    spki_sha256: String,
}

static ACTIVE_LEAF_SNAPSHOTS: OnceLock<Mutex<HashMap<PathBuf, ActiveLeafSnapshot>>> =
    OnceLock::new();
static OTA_LAST_WARNINGS: OnceLock<Mutex<HashMap<PathBuf, String>>> = OnceLock::new();

fn active_snapshot_map() -> &'static Mutex<HashMap<PathBuf, ActiveLeafSnapshot>> {
    ACTIVE_LEAF_SNAPSHOTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ota_warning_map() -> &'static Mutex<HashMap<PathBuf, String>> {
    OTA_LAST_WARNINGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn set_ota_warning(cert_dir: &Path, warning: String) {
    if let Ok(mut guard) = ota_warning_map().lock() {
        guard.insert(cert_dir.to_path_buf(), warning);
    }
}

fn read_ota_warning(cert_dir: &Path) -> Option<String> {
    ota_warning_map()
        .lock()
        .ok()
        .and_then(|g| g.get(cert_dir).cloned())
}

fn clear_ota_warning(cert_dir: &Path) {
    if let Ok(mut guard) = ota_warning_map().lock() {
        guard.remove(cert_dir);
    }
}

fn record_active_leaf_snapshot(cert_dir: &Path, cert_mode: &str, meta: &X509Metadata) {
    if let Ok(mut guard) = active_snapshot_map().lock() {
        guard.insert(
            cert_dir.to_path_buf(),
            ActiveLeafSnapshot {
                cert_mode: cert_mode.to_string(),
                expires_at: meta.expires_at_rfc3339.clone(),
                expires_at_unix: meta.not_after_unix,
                spki_sha256: meta.spki_sha256.clone(),
            },
        );
    }
}

fn read_active_leaf_snapshot(cert_dir: &Path) -> Option<ActiveLeafSnapshot> {
    active_snapshot_map()
        .lock()
        .ok()
        .and_then(|g| g.get(cert_dir).cloned())
}

fn clear_active_leaf_snapshot(cert_dir: &Path) {
    if let Ok(mut guard) = active_snapshot_map().lock() {
        guard.remove(cert_dir);
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_unix_rfc3339(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

// ---------------------------------------------------------------------------
// Minimal, strict ASN.1 DER X.509 v3 extractor (validity, SPKI, SANs)
// ---------------------------------------------------------------------------

struct DerElement<'a> {
    tag: u8,
    full_tlv: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn parse_der_element(input: &[u8]) -> Result<DerElement<'_>, String> {
    if input.len() < 2 {
        return Err("Truncated DER element".to_string());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("Invalid DER length encoding".to_string());
        }
        let mut val: usize = 0;
        for &b in &input[2..2 + num_bytes] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + num_bytes)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER element exceeds buffer length".to_string());
    }
    Ok(DerElement {
        tag,
        full_tlv: &input[..end],
        value: &input[header_len..end],
        rest: &input[end..],
    })
}

fn parse_asn1_time(elem: &DerElement<'_>) -> Result<i64, String> {
    let s = std::str::from_utf8(elem.value)
        .map_err(|_| "Invalid UTF-8 in X.509 timestamp".to_string())?;
    let trimmed = s.strip_suffix('Z').unwrap_or(s);
    let (year, rest) = match elem.tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1)
            if trimmed.len() < 12 {
                return Err(format!("Malformed UTCTime: {}", s));
            }
            let yy: i32 = trimmed[0..2]
                .parse()
                .map_err(|_| format!("Invalid UTCTime year: {}", s))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &trimmed[2..])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if trimmed.len() < 14 {
                return Err(format!("Malformed GeneralizedTime: {}", s));
            }
            let year: i32 = trimmed[0..4]
                .parse()
                .map_err(|_| format!("Invalid GeneralizedTime year: {}", s))?;
            (year, &trimmed[4..])
        }
        other => return Err(format!("Unexpected ASN.1 time tag 0x{:02x}", other)),
    };

    let month: u32 = rest[0..2]
        .parse()
        .map_err(|_| format!("Invalid X.509 month: {}", s))?;
    let day: u32 = rest[2..4]
        .parse()
        .map_err(|_| format!("Invalid X.509 day: {}", s))?;
    let hour: u32 = rest[4..6]
        .parse()
        .map_err(|_| format!("Invalid X.509 hour: {}", s))?;
    let minute: u32 = rest[6..8]
        .parse()
        .map_err(|_| format!("Invalid X.509 minute: {}", s))?;
    let second: u32 = rest[8..10]
        .parse()
        .map_err(|_| format!("Invalid X.509 second: {}", s))?;

    let dt = Utc
        .with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()
        .ok_or_else(|| format!("Invalid calendar date in X.509 timestamp: {}", s))?;
    Ok(dt.timestamp())
}

fn parse_san_extension(ext_value: &[u8], san_dns: &mut Vec<String>, san_ips: &mut Vec<IpAddr>) {
    let Ok(seq) = parse_der_element(ext_value) else {
        return;
    };
    if seq.tag != 0x30 {
        return;
    }
    let mut cur = seq.value;
    while !cur.is_empty() {
        let Ok(elem) = parse_der_element(cur) else {
            break;
        };
        match elem.tag {
            0x82 => {
                // dNSName [2] IMPLICIT IA5String
                if let Ok(dns) = std::str::from_utf8(elem.value) {
                    san_dns.push(dns.to_string());
                }
            }
            0x87 => {
                // iPAddress [7] IMPLICIT OCTET STRING (4 bytes IPv4 or 16 bytes IPv6)
                if elem.value.len() == 4 {
                    let octets: [u8; 4] = [
                        elem.value[0],
                        elem.value[1],
                        elem.value[2],
                        elem.value[3],
                    ];
                    san_ips.push(IpAddr::V4(Ipv4Addr::from(octets)));
                } else if elem.value.len() == 16 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(elem.value);
                    san_ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
            _ => {}
        }
        cur = elem.rest;
    }
}

/// Extract X.509 validity (`notBefore`, `notAfter`), exact `SubjectPublicKeyInfo`
/// SHA-256 fingerprint, and Subject Alternative Names (DNS + IP) from a DER
/// certificate.
pub fn parse_x509_metadata(cert_der: &[u8]) -> Result<X509Metadata, String> {
    let cert_seq = parse_der_element(cert_der)?;
    if cert_seq.tag != 0x30 {
        return Err("X.509 certificate root must be SEQUENCE".to_string());
    }
    let tbs_seq = parse_der_element(cert_seq.value)?;
    if tbs_seq.tag != 0x30 {
        return Err("X.509 TBSCertificate must be SEQUENCE".to_string());
    }

    let mut cur = tbs_seq.value;

    // Optional explicit [0] version
    let first = parse_der_element(cur)?;
    cur = if first.tag == 0xA0 { first.rest } else { cur };

    // serialNumber (INTEGER)
    let _serial = parse_der_element(cur)?;
    cur = _serial.rest;

    // signature (AlgorithmIdentifier)
    let _sig_alg = parse_der_element(cur)?;
    cur = _sig_alg.rest;

    // issuer (Name)
    let _issuer = parse_der_element(cur)?;
    cur = _issuer.rest;

    // validity (SEQUENCE { notBefore, notAfter })
    let validity = parse_der_element(cur)?;
    if validity.tag != 0x30 {
        return Err("X.509 Validity must be SEQUENCE".to_string());
    }
    let nb_elem = parse_der_element(validity.value)?;
    let na_elem = parse_der_element(nb_elem.rest)?;
    let not_before_unix = parse_asn1_time(&nb_elem)?;
    let not_after_unix = parse_asn1_time(&na_elem)?;
    cur = validity.rest;

    // subject (Name)
    let _subject = parse_der_element(cur)?;
    cur = _subject.rest;

    // subjectPublicKeyInfo (SEQUENCE) — hash exact DER TLV bytes for SPKI SHA-256 pin
    let spki = parse_der_element(cur)?;
    if spki.tag != 0x30 {
        return Err("X.509 SubjectPublicKeyInfo must be SEQUENCE".to_string());
    }
    let spki_der = spki.full_tlv.to_vec();
    let spki_sha256 = hex::encode(Sha256::digest(&spki_der));
    cur = spki.rest;

    // Optional fields: issuerUniqueID [1], subjectUniqueID [2], extensions [3] (0xA3)
    let mut san_dns = Vec::new();
    let mut san_ips = Vec::new();
    // OID 2.5.29.17 (id-ce-subjectAltName) DER value bytes: 55 1D 11
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

    while !cur.is_empty() {
        let Ok(elem) = parse_der_element(cur) else {
            break;
        };
        if elem.tag == 0xA3 {
            if let Ok(exts_seq) = parse_der_element(elem.value) {
                if exts_seq.tag == 0x30 {
                    let mut ext_cur = exts_seq.value;
                    while !ext_cur.is_empty() {
                        let Ok(ext) = parse_der_element(ext_cur) else {
                            break;
                        };
                        if ext.tag == 0x30 {
                            if let Ok(oid) = parse_der_element(ext.value) {
                                if oid.tag == 0x06 && oid.value == OID_SAN {
                                    let mut val_cur = oid.rest;
                                    if let Ok(next) = parse_der_element(val_cur) {
                                        // Skip optional critical BOOLEAN (0x01)
                                        let octets = if next.tag == 0x01 {
                                            parse_der_element(next.rest).ok()
                                        } else {
                                            Some(next)
                                        };
                                        if let Some(oct) = octets {
                                            if oct.tag == 0x04 {
                                                parse_san_extension(
                                                    oct.value,
                                                    &mut san_dns,
                                                    &mut san_ips,
                                                );
                                            }
                                        }
                                        let _ = &mut val_cur;
                                    }
                                }
                            }
                        }
                        ext_cur = ext.rest;
                    }
                }
            }
        }
        cur = elem.rest;
    }

    Ok(X509Metadata {
        not_before_unix,
        not_after_unix,
        expires_at_rfc3339: format_unix_rfc3339(not_after_unix),
        spki_der,
        spki_sha256,
        san_dns,
        san_ips,
    })
}

/// Convert Unix epoch seconds to `rcgen`'s `OffsetDateTime` via `rcgen::date_time_ymd`
/// without requiring a direct `time` dependency in `Cargo.toml`.
fn rcgen_time_from_unix(unix_secs: i64) -> Result<rcgen::CertificateParams, String> {
    let _ = unix_secs;
    Err("use apply_validity_window".to_string())
}

fn apply_validity_window(
    params: &mut rcgen::CertificateParams,
    not_before_unix: i64,
    not_after_unix: i64,
) -> Result<(), String> {
    let to_odt = |ts: i64| -> Result<_, String> {
        let dt = Utc
            .timestamp_opt(ts, 0)
            .single()
            .ok_or_else(|| format!("Invalid timestamp {}", ts))?;
        let day_start = rcgen::date_time_ymd(dt.year(), dt.month() as u8, dt.day() as u8);
        let secs_in_day =
            (dt.hour() as u64) * 3600 + (dt.minute() as u64) * 60 + (dt.second() as u64);
        Ok(day_start + Duration::from_secs(secs_in_day))
    };
    params.not_before = to_odt(not_before_unix)?;
    params.not_after = to_odt(not_after_unix)?;
    let _ = rcgen_time_from_unix;
    Ok(())
}

/// Check Unix permissions on a private key file, tightening to `0600` when
/// group/world bits are set and returning a diagnostic warning if the key had
/// loose permissions or could not be tightened.
pub fn enforce_or_warn_key_permissions(key_path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(key_path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                let tighten = std::fs::set_permissions(
                    key_path,
                    std::fs::Permissions::from_mode(0o600),
                );
                return match tighten {
                    Ok(()) => Some(format!(
                        "Tightened loose permissions ({:04o} -> 0600) on {}",
                        mode,
                        key_path.display()
                    )),
                    Err(e) => Some(format!(
                        "Private key {} has overly broad permissions ({:04o}) and could not be tightened to 0600: {}",
                        key_path.display(),
                        mode,
                        e
                    )),
                };
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = key_path;
        None
    }
}

fn write_file_mode(path: &Path, contents: &[u8], mode_0600: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create cert directory {}: {}", parent.display(), e))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents)
        .map_err(|e| format!("Failed to stage {}: {}", path.display(), e))?;
    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 on {}: {}", path.display(), e))?;
    }
    #[cfg(not(unix))]
    let _ = mode_0600;
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("Failed to commit {}: {}", path.display(), e))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// LocalCaManager — Per-Device Local Root CA & Ephemeral Leaf Rotation
// ---------------------------------------------------------------------------

pub struct LocalCaManager {
    cert_dir: PathBuf,
}

impl LocalCaManager {
    pub fn new(cert_dir: PathBuf) -> Self {
        Self { cert_dir }
    }

    pub fn ca_cert_path(&self) -> PathBuf {
        self.cert_dir.join(LOCAL_CA_CERT_FILE)
    }

    pub fn ca_key_path(&self) -> PathBuf {
        self.cert_dir.join(LOCAL_CA_KEY_FILE)
    }

    pub fn has_local_ca(&self) -> bool {
        self.ca_cert_path().exists() && self.ca_key_path().exists()
    }

    fn build_ca_params(not_before_unix: i64, not_after_unix: i64) -> Result<rcgen::CertificateParams, String> {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, LOCAL_CA_COMMON_NAME);
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "iyou_home Local Enclave");
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        params.key_identifier_method = rcgen::KeyIdMethod::Sha256;
        apply_validity_window(&mut params, not_before_unix, not_after_unix)?;
        Ok(params)
    }

    fn build_leaf_params(not_before_unix: i64, not_after_unix: i64) -> Result<rcgen::CertificateParams, String> {
        let mut params = rcgen::CertificateParams::new(vec![
            "home.iyou.me".to_string(),
            "localhost".to_string(),
        ])
        .map_err(|e| format!("Leaf certificate params failed: {}", e))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "home.iyou.me");
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        params.is_ca = rcgen::IsCa::NoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.key_identifier_method = rcgen::KeyIdMethod::Sha256;
        apply_validity_window(&mut params, not_before_unix, not_after_unix)?;
        Ok(params)
    }

    /// Generate a fresh per-device ECDSA P-256 Local Root CA (`BasicConstraints::Constrained(0)`)
    /// and persist `local_ca.crt` + `local_ca.key` (`0600` on Unix).
    pub fn generate_and_persist_ca(&self) -> Result<X509Metadata, String> {
        let now = now_unix_secs();
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("Local CA ECDSA P-256 key generation failed: {}", e))?;
        let params = Self::build_ca_params(now - NOT_BEFORE_SKEW_SECS, now + LOCAL_CA_TTL_SECS)?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("Local CA self-signing failed: {}", e))?;

        let meta = parse_x509_metadata(cert.der().as_ref())?;
        write_file_mode(&self.ca_cert_path(), cert.pem().as_bytes(), false)?;
        write_file_mode(&self.ca_key_path(), key_pair.serialize_pem().as_bytes(), true)?;
        Ok(meta)
    }

    /// Load the persisted Local Root CA and mint an **in-memory ephemeral leaf**
    /// (`24h` validity, ECDSA P-256, SANs: `home.iyou.me`, `localhost`,
    /// `127.0.0.1`, `::1`). The leaf private key never touches disk.
    pub fn mint_ephemeral_leaf(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, X509Metadata), String> {
        let ca_cert_path = self.ca_cert_path();
        let ca_key_path = self.ca_key_path();

        if let Some(warn) = enforce_or_warn_key_permissions(&ca_key_path) {
            eprintln!("[WARN] TLS: {}", warn);
        }

        let mut cert_file = BufReader::new(
            std::fs::File::open(&ca_cert_path)
                .map_err(|e| format!("Unreadable Local CA cert {}: {}", ca_cert_path.display(), e))?,
        );
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_file)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Corrupt Local CA cert PEM {}: {}", ca_cert_path.display(), e))?;
        let ca_cert_der = ca_certs
            .into_iter()
            .next()
            .ok_or_else(|| format!("No certificate found in {}", ca_cert_path.display()))?;

        let ca_meta = parse_x509_metadata(ca_cert_der.as_ref())?;
        let now = now_unix_secs();
        if now >= ca_meta.not_after_unix {
            return Err(format!(
                "Local Root CA {} expired at {}",
                ca_cert_path.display(),
                ca_meta.expires_at_rfc3339
            ));
        }

        let ca_key_pem = std::fs::read_to_string(&ca_key_path)
            .map_err(|e| format!("Unreadable Local CA key {}: {}", ca_key_path.display(), e))?;
        let ca_key_pair = rcgen::KeyPair::from_pem(&ca_key_pem)
            .map_err(|e| format!("Corrupt Local CA key PEM {}: {}", ca_key_path.display(), e))?;

        // Ensure the stored CA key matches the stored CA certificate SPKI.
        let expected_ca_spki_sha256 = hex::encode(Sha256::digest(ca_key_pair.public_key_der()));
        if expected_ca_spki_sha256 != ca_meta.spki_sha256 {
            return Err("Local CA private key does not match local_ca.crt public key".to_string());
        }

        // Reconstruct issuer descriptor matching local_ca.crt DN + KeyIdMethod + KeyUsage.
        let issuer_params = Self::build_ca_params(ca_meta.not_before_unix, ca_meta.not_after_unix)?;
        let issuer_cert = issuer_params
            .self_signed(&ca_key_pair)
            .map_err(|e| format!("Local CA issuer reconstruction failed: {}", e))?;

        // Mint fresh in-memory 24h ephemeral leaf (ECDSA P-256).
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("Ephemeral leaf key generation failed: {}", e))?;
        let leaf_params =
            Self::build_leaf_params(now - NOT_BEFORE_SKEW_SECS, now + EPHEMERAL_LEAF_TTL_SECS)?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer_cert, &ca_key_pair)
            .map_err(|e| format!("Local CA leaf signing failed: {}", e))?;

        let leaf_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_meta = parse_x509_metadata(leaf_der.as_ref())?;
        let leaf_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        println!(
            "TLS: serving 24h ephemeral leaf signed by Local Enclave CA (spki={})",
            &leaf_meta.spki_sha256[..16]
        );
        Ok((vec![leaf_der, ca_cert_der], leaf_key_der, leaf_meta))
    }

    /// Provision the per-device Local Root CA and attempt OS trust-store installation.
    pub fn provision_local_ca(&self) -> Result<LocalCaActionResult, String> {
        let need_generate = if self.has_local_ca() {
            self.mint_ephemeral_leaf().is_err()
        } else {
            true
        };
        let ca_meta = if need_generate {
            self.generate_and_persist_ca()?
        } else {
            let mut cert_file = BufReader::new(
                std::fs::File::open(self.ca_cert_path())
                    .map_err(|e| format!("Failed to read existing Local CA: {}", e))?,
            );
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_file)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("Corrupt existing Local CA: {}", e))?;
            parse_x509_metadata(certs[0].as_ref())?
        };

        // Pre-warm an ephemeral leaf snapshot so get_tls_status immediately reflects
        // the new `local_ca_ephemeral` leaf SPKI + 24h expiry.
        if let Ok((_certs, _key, leaf_meta)) = self.mint_ephemeral_leaf() {
            record_active_leaf_snapshot(&self.cert_dir, "local_ca_ephemeral", &leaf_meta);
        }

        let ca_path = self.ca_cert_path();
        let (trust_store_installed, message, manual_instructions) =
            install_ca_in_os_trust_store(&ca_path);

        let tls_status = check_tls_status_in_dir(&self.cert_dir);
        Ok(LocalCaActionResult {
            status: if trust_store_installed {
                "trusted".to_string()
            } else {
                "generated_manual_trust_required".to_string()
            },
            ca_cert_path: ca_path.to_string_lossy().to_string(),
            spki_sha256: ca_meta.spki_sha256,
            trust_store_installed,
            message,
            manual_instructions,
            tls_status,
        })
    }

    /// Revoke the Local Root CA from the OS trust store (best-effort on macOS)
    /// and remove `local_ca.crt` and `local_ca.key` from disk.
    pub fn revoke_local_ca(&self) -> Result<LocalCaActionResult, String> {
        let ca_path = self.ca_cert_path();
        let key_path = self.ca_key_path();

        let (removed_from_store, store_note, manual_instructions) =
            remove_ca_from_os_trust_store(&ca_path);

        for target in [&ca_path, &key_path] {
            match std::fs::remove_file(target) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!("Failed to remove {}: {}", target.display(), e));
                }
            }
        }
        clear_active_leaf_snapshot(&self.cert_dir);

        let tls_status = check_tls_status_in_dir(&self.cert_dir);
        Ok(LocalCaActionResult {
            status: "revoked".to_string(),
            ca_cert_path: ca_path.to_string_lossy().to_string(),
            spki_sha256: String::new(),
            trust_store_installed: false,
            message: if removed_from_store {
                "Local Enclave CA revoked from OS trust store and deleted from disk. Restart iyou_home to rotate active TLS listeners.".to_string()
            } else {
                format!(
                    "Local Enclave CA files deleted from disk. {}",
                    store_note
                )
            },
            manual_instructions,
            tls_status,
        })
    }
}

fn install_ca_in_os_trust_store(ca_cert_path: &Path) -> (bool, String, Option<String>) {
    let cert_str = ca_cert_path.to_string_lossy().to_string();

    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        // 1. Try System keychain (succeeds when elevated).
        let sys_out = Command::new("/usr/bin/security")
            .args([
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                "/Library/Keychains/System.keychain",
                &cert_str,
            ])
            .output();

        if let Ok(out) = sys_out {
            if out.status.success() {
                return (
                    true,
                    "Local Enclave CA installed and trusted in macOS System Keychain. Restart iyou_home to activate CA-signed ephemeral leaves.".to_string(),
                    None,
                );
            }
        }

        // 2. Fallback: User login keychain with explicit trustRoot settings (prompts native macOS auth dialog).
        if let Ok(home) = std::env::var("HOME") {
            let login_kc = format!("{}/Library/Keychains/login.keychain-db", home);
            let user_out = Command::new("/usr/bin/security")
                .args([
                    "add-trusted-cert",
                    "-r",
                    "trustRoot",
                    "-k",
                    &login_kc,
                    &cert_str,
                ])
                .output();
            if let Ok(out) = user_out {
                if out.status.success() {
                    return (
                        true,
                        "Local Enclave CA installed and trusted in your macOS login keychain. Restart iyou_home to activate CA-signed ephemeral leaves.".to_string(),
                        None,
                    );
                }
            }
        }

        let cmd_hint = format!(
            "sudo /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"{}\"",
            cert_str
        );
        (
            false,
            "Local Enclave CA generated, but macOS Keychain trust requires administrator confirmation.".to_string(),
            Some(cmd_hint),
        )
    }

    #[cfg(target_os = "windows")]
    {
        let cmd_hint = format!("certutil -user -addstore Root \"{}\"", cert_str);
        (
            false,
            "Local Enclave CA generated. Run certutil to trust it in your Windows Root store.".to_string(),
            Some(cmd_hint),
        )
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let cmd_hint = format!(
            "sudo cp \"{}\" /usr/local/share/ca-certificates/iyou-home-local-ca.crt && sudo update-ca-certificates",
            cert_str
        );
        (
            false,
            "Local Enclave CA generated. Install it with update-ca-certificates (or certutil for NSS/Firefox).".to_string(),
            Some(cmd_hint),
        )
    }
}

fn remove_ca_from_os_trust_store(_ca_cert_path: &Path) -> (bool, String, Option<String>) {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let mut removed = false;
        if let Ok(out) = Command::new("/usr/bin/security")
            .args([
                "delete-certificate",
                "-c",
                LOCAL_CA_COMMON_NAME,
                "/Library/Keychains/System.keychain",
            ])
            .output()
        {
            if out.status.success() {
                removed = true;
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let login_kc = format!("{}/Library/Keychains/login.keychain-db", home);
            if let Ok(out) = Command::new("/usr/bin/security")
                .args(["delete-certificate", "-c", LOCAL_CA_COMMON_NAME, &login_kc])
                .output()
            {
                if out.status.success() {
                    removed = true;
                }
            }
        }
        if removed {
            (true, "Removed from macOS Keychain.".to_string(), None)
        } else {
            (
                false,
                "If previously trusted in System Keychain, remove it manually:".to_string(),
                Some(format!(
                    "sudo /usr/bin/security delete-certificate -c \"{}\" /Library/Keychains/System.keychain",
                    LOCAL_CA_COMMON_NAME
                )),
            )
        }
    }

    #[cfg(target_os = "windows")]
    {
        (
            false,
            "Remove the CA from Windows Root store if previously installed:".to_string(),
            Some(format!("certutil -user -delstore Root \"{}\"", LOCAL_CA_COMMON_NAME)),
        )
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        (
            false,
            "Remove the CA from system trust if previously installed:".to_string(),
            Some("sudo rm -f /usr/local/share/ca-certificates/iyou-home-local-ca.crt && sudo update-ca-certificates --fresh".to_string()),
        )
    }
}

// ---------------------------------------------------------------------------
// Status & Runtime Resolution
// ---------------------------------------------------------------------------

pub fn check_tls_status_in_dir(cert_dir: &Path) -> TlsStatus {
    check_tls_status_in_dir_at(cert_dir, now_unix_secs())
}

pub fn check_tls_status_in_dir_at(cert_dir: &Path, now_unix: i64) -> TlsStatus {
    let cert_path = cert_dir.join(RUNTIME_CERT_FILE);
    let key_path = cert_dir.join(RUNTIME_KEY_FILE);
    let local_ca = LocalCaManager::new(cert_dir.to_path_buf());
    let active_snap = read_active_leaf_snapshot(cert_dir);

    let has_prod_cert = cert_path.exists();
    let has_prod_key = key_path.exists();
    let mut warnings: Vec<String> = Vec::new();
    if let Some(ota_warn) = read_ota_warning(cert_dir) {
        warnings.push(ota_warn);
    }
    let mut expired_flag = false;

    // 1. Evaluate operator-provisioned production certs if present.
    if has_prod_cert && has_prod_key {
        if let Some(perm_warn) = enforce_or_warn_key_permissions(&key_path) {
            warnings.push(perm_warn);
        }
        match parse_runtime_certs_with_metadata(&cert_path, &key_path, now_unix) {
            Ok((_certs, _key, meta)) => {
                return TlsStatus {
                    is_production_cert: true,
                    domain: "home.iyou.me".to_string(),
                    cert_path: cert_path.to_string_lossy().to_string(),
                    cert_mode: "production".to_string(),
                    expires_at: Some(meta.expires_at_rfc3339),
                    expires_at_unix: Some(meta.not_after_unix),
                    is_expired: false,
                    spki_sha256: meta.spki_sha256,
                    warning: if warnings.is_empty() {
                        None
                    } else {
                        Some(warnings.join("; "))
                    },
                };
            }
            Err(RuntimeCertError::Expired { meta }) => {
                expired_flag = true;
                warnings.push(format!(
                    "production.crt expired at {}; falling back to local enclave TLS",
                    meta.expires_at_rfc3339
                ));
                // Fall through cleanly to Local CA or ephemeral fallback below.
            }
            Err(RuntimeCertError::Other(msg)) => {
                return TlsStatus {
                    is_production_cert: false,
                    domain: "home.iyou.me".to_string(),
                    cert_path: cert_path.to_string_lossy().to_string(),
                    cert_mode: "ephemeral_untrusted".to_string(),
                    expires_at: None,
                    expires_at_unix: None,
                    is_expired: false,
                    spki_sha256: String::new(),
                    warning: Some(msg),
                };
            }
        }
    } else if has_prod_cert || has_prod_key {
        // Half-provisioned: resolution fails closed, report honestly.
        let path_msg = if has_prod_cert {
            cert_path.to_string_lossy().to_string()
        } else {
            format!("incomplete: {} missing", RUNTIME_CERT_FILE)
        };
        return TlsStatus {
            is_production_cert: false,
            domain: "home.iyou.me".to_string(),
            cert_path: path_msg,
            cert_mode: "ephemeral_untrusted".to_string(),
            expires_at: None,
            expires_at_unix: None,
            is_expired: false,
            spki_sha256: String::new(),
            warning: Some(format!(
                "Incomplete TLS certificate pair in {}: both {} and {} must be present",
                cert_dir.display(),
                RUNTIME_CERT_FILE,
                RUNTIME_KEY_FILE
            )),
        };
    }

    // 2. Evaluate per-device Local Root CA (`local_ca.crt` + `local_ca.key`).
    if local_ca.has_local_ca() {
        if let Some(perm_warn) = enforce_or_warn_key_permissions(&local_ca.ca_key_path()) {
            warnings.push(perm_warn);
        }
        if let Ok(mut f) = std::fs::File::open(local_ca.ca_cert_path()).map(BufReader::new) {
            if let Ok(ca_certs) = rustls_pemfile::certs(&mut f).collect::<Result<Vec<_>, _>>() {
                if let Some(ca_der) = ca_certs.first() {
                    if let Ok(ca_meta) = parse_x509_metadata(ca_der.as_ref()) {
                        if now_unix < ca_meta.not_after_unix {
                            let (expires_at, expires_at_unix, spki_sha256) = match active_snap {
                                Some(ref s) if s.cert_mode == "local_ca_ephemeral" => (
                                    Some(s.expires_at.clone()),
                                    Some(s.expires_at_unix),
                                    s.spki_sha256.clone(),
                                ),
                                _ => (
                                    Some(ca_meta.expires_at_rfc3339),
                                    Some(ca_meta.not_after_unix),
                                    ca_meta.spki_sha256,
                                ),
                            };
                            return TlsStatus {
                                is_production_cert: false,
                                domain: "home.iyou.me".to_string(),
                                cert_path: local_ca.ca_cert_path().to_string_lossy().to_string(),
                                cert_mode: "local_ca_ephemeral".to_string(),
                                expires_at,
                                expires_at_unix,
                                is_expired: expired_flag,
                                spki_sha256,
                                warning: if warnings.is_empty() {
                                    None
                                } else {
                                    Some(warnings.join("; "))
                                },
                            };
                        } else {
                            expired_flag = true;
                            warnings.push(format!(
                                "local_ca.crt expired at {}; re-provision Local Enclave CA",
                                ca_meta.expires_at_rfc3339
                            ));
                        }
                    }
                }
            }
        }
    }

    // 3. Default zero-disk ephemeral self-signed fallback.
    let (expires_at, expires_at_unix, spki_sha256) = match active_snap {
        Some(ref s) if s.cert_mode == "ephemeral_untrusted" => (
            Some(s.expires_at.clone()),
            Some(s.expires_at_unix),
            s.spki_sha256.clone(),
        ),
        _ => (None, None, String::new()),
    };

    TlsStatus {
        is_production_cert: false,
        domain: "home.iyou.me".to_string(),
        cert_path: "ephemeral (in-memory)".to_string(),
        cert_mode: "ephemeral_untrusted".to_string(),
        expires_at,
        expires_at_unix,
        is_expired: expired_flag,
        spki_sha256,
        warning: if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        },
    }
}

/// Reload live TLS acceptors for SigBridge (`:9001`) and Prosody (`:5222`),
/// refreshing `ACTIVE_LEAF_SNAPSHOTS` (for `BRIDGE_HELLO` `cert_spki_sha256`)
/// and emitting `"tls://status-changed"` to the frontend.
pub fn reload_live_tls(app: &tauri::AppHandle) -> Result<TlsStatus, String> {
    use tauri::{Emitter, Manager};
    let cert_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Cannot resolve certs directory: {}", e))?
        .join("certs");
    let status = if let Some(live_tls) = app.try_state::<LiveTlsState>() {
        live_tls.reload_from_dir(&cert_dir)?
    } else {
        let (certs, key) = resolve_tls_assets(&cert_dir)?;
        let _ = build_tls_acceptor(certs, key)?;
        clear_ota_warning(&cert_dir);
        check_tls_status_in_dir(&cert_dir)
    };
    let _ = app.emit("tls://status-changed", &status);
    Ok(status)
}

#[tauri::command]
pub fn get_tls_status(app: tauri::AppHandle) -> Result<TlsStatus, String> {
    use tauri::Manager;
    let cert_dir = match app.path().app_local_data_dir() {
        Ok(dir) => dir.join("certs"),
        Err(e) => return Err(format!("Cannot resolve certs directory: {}", e)),
    };
    Ok(check_tls_status_in_dir(&cert_dir))
}

#[tauri::command]
pub fn provision_local_ca(app: tauri::AppHandle) -> Result<LocalCaActionResult, String> {
    use tauri::Manager;
    if crate::enclave_is_locked(&app) {
        return Err(
            "ERR_ENCLAVE_LOCKED: Unlock iyou_home before provisioning the Local Enclave CA"
                .to_string(),
        );
    }
    let cert_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Cannot resolve certs directory: {}", e))?
        .join("certs");
    let mut result = LocalCaManager::new(cert_dir).provision_local_ca()?;
    if let Ok(reloaded_status) = reload_live_tls(&app) {
        result.tls_status = reloaded_status;
    }
    Ok(result)
}

#[tauri::command]
pub fn revoke_local_ca(app: tauri::AppHandle) -> Result<LocalCaActionResult, String> {
    use tauri::Manager;
    if crate::enclave_is_locked(&app) {
        return Err(
            "ERR_ENCLAVE_LOCKED: Unlock iyou_home before revoking the Local Enclave CA".to_string(),
        );
    }
    let cert_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Cannot resolve certs directory: {}", e))?
        .join("certs");
    let mut result = LocalCaManager::new(cert_dir).revoke_local_ca()?;
    if let Ok(reloaded_status) = reload_live_tls(&app) {
        result.tls_status = reloaded_status;
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// Over-The-Air (OTA) TLS Certificate Bundle Verification & Atomic Installer
// ---------------------------------------------------------------------------

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Pure RFC 7693 BLAKE2b-512 digest used for Minisign `"ED"` prehashed
/// signature verification without adding external Cargo dependencies.
fn blake2b_512(input: &[u8]) -> [u8; 64] {
    #[inline]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, is_last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            let mut word = [0u8; 8];
            word.copy_from_slice(&block[i * 8..(i + 1) * 8]);
            m[i] = u64::from_le_bytes(word);
        }

        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..16].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if is_last {
            v[14] = !v[14];
        }

        for round in &BLAKE2B_SIGMA {
            g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
            g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
            g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
            g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
            g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
            g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
            g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
            g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
        }

        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ 64u64;

    if input.is_empty() {
        compress(&mut h, &[0u8; 128], 0, true);
    } else {
        let mut offset = 0usize;
        while input.len() - offset > 128 {
            let mut block = [0u8; 128];
            block.copy_from_slice(&input[offset..offset + 128]);
            offset += 128;
            compress(&mut h, &block, offset as u128, false);
        }
        let mut last = [0u8; 128];
        let rem = input.len() - offset;
        last[..rem].copy_from_slice(&input[offset..]);
        compress(&mut h, &last, input.len() as u128, true);
    }

    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn decode_minisign_text(raw_or_b64: &str) -> Result<String, String> {
    let trimmed = raw_or_b64.trim();
    if trimmed.is_empty() {
        return Err("Empty Minisign input".to_string());
    }
    if trimmed.contains('\n') || trimmed.starts_with("untrusted comment:") {
        return Ok(trimmed.to_string());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| format!("Invalid base64 Minisign envelope: {}", e))?;
    String::from_utf8(decoded).map_err(|e| format!("Minisign envelope is not UTF-8: {}", e))
}

fn parse_minisign_pubkey(pubkey_b64_or_text: &str) -> Result<([u8; 8], Ed25519VerifyingKey), String> {
    let text = decode_minisign_text(pubkey_b64_or_text)?;
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let key_b64 = if lines.len() >= 2 && lines[0].starts_with("untrusted comment:") {
        lines[1]
    } else if lines.len() == 1 {
        lines[0]
    } else {
        return Err("Malformed Minisign public key format".to_string());
    };
    let raw = base64::engine::general_purpose::STANDARD
        .decode(key_b64)
        .map_err(|e| format!("Invalid Minisign public key base64: {}", e))?;
    if raw.len() != 42 {
        return Err(format!("Invalid Minisign public key length: {} (expected 42)", raw.len()));
    }
    if &raw[0..2] != b"Ed" {
        return Err("Unsupported Minisign public key algorithm (expected 'Ed')".to_string());
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&raw[2..10]);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&raw[10..42]);
    let vk = Ed25519VerifyingKey::from_bytes(&pk)
        .map_err(|e| format!("Invalid Ed25519 verifying key in Minisign pubkey: {}", e))?;
    Ok((key_id, vk))
}

/// Verify a Minisign signature (raw 4-line text or base64-encoded 4-line text)
/// supporting both standard prehashed `"ED"` (BLAKE2b-512) and legacy `"Ed"`
/// modes, checking key ID, primary signature, and trusted-comment global sig.
pub fn verify_minisign_signature(
    pubkey_b64_or_text: &str,
    sig_b64_or_text: &str,
    message: &[u8],
) -> Result<(), String> {
    let (expected_key_id, vk) = parse_minisign_pubkey(pubkey_b64_or_text)?;
    let text = decode_minisign_text(sig_b64_or_text)?;
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    if lines.len() < 4 {
        return Err("Malformed Minisign signature: expected 4 lines".to_string());
    }
    if !lines[0].starts_with("untrusted comment:") {
        return Err("Malformed Minisign signature: missing untrusted comment header".to_string());
    }
    let sig_raw = base64::engine::general_purpose::STANDARD
        .decode(lines[1].trim())
        .map_err(|e| format!("Invalid Minisign signature base64: {}", e))?;
    if sig_raw.len() != 74 {
        return Err(format!(
            "Invalid Minisign signature length: {} (expected 74)",
            sig_raw.len()
        ));
    }
    let alg = &sig_raw[0..2];
    let is_prehashed = match alg {
        b"ED" => true,
        b"Ed" => false,
        _ => {
            return Err("Unsupported Minisign signature algorithm (expected 'ED' or 'Ed')".to_string());
        }
    };
    if sig_raw[2..10] != expected_key_id {
        return Err("Minisign signature key ID does not match trusted updater public key".to_string());
    }
    let mut primary_sig_bytes = [0u8; 64];
    primary_sig_bytes.copy_from_slice(&sig_raw[10..74]);
    let primary_sig = Ed25519Signature::from_bytes(&primary_sig_bytes);

    let trusted_comment = lines[2]
        .strip_prefix("trusted comment: ")
        .ok_or_else(|| "Malformed Minisign signature: missing 'trusted comment: ' line".to_string())?;

    let global_sig_raw = base64::engine::general_purpose::STANDARD
        .decode(lines[3].trim())
        .map_err(|e| format!("Invalid Minisign global signature base64: {}", e))?;
    if global_sig_raw.len() != 64 {
        return Err(format!(
            "Invalid Minisign global signature length: {} (expected 64)",
            global_sig_raw.len()
        ));
    }
    let mut global_sig_bytes = [0u8; 64];
    global_sig_bytes.copy_from_slice(&global_sig_raw);
    let global_sig = Ed25519Signature::from_bytes(&global_sig_bytes);

    if is_prehashed {
        let digest = blake2b_512(message);
        vk.verify(&digest, &primary_sig)
            .map_err(|_| "Minisign prehashed signature verification failed".to_string())?;
    } else {
        vk.verify(message, &primary_sig)
            .map_err(|_| "Minisign legacy signature verification failed".to_string())?;
    }

    let mut global_payload = Vec::with_capacity(64 + trusted_comment.len());
    global_payload.extend_from_slice(&primary_sig_bytes);
    global_payload.extend_from_slice(trusted_comment.as_bytes());
    vk.verify(&global_payload, &global_sig)
        .map_err(|_| "Minisign trusted-comment global signature verification failed".to_string())?;

    Ok(())
}

/// Zero-trust OTA certificate bundle verifier and atomic installer.
///
/// Validates fail-closed BEFORE writing anything to disk:
/// 1. Parses `cert_pem` and `key_pem` via `rustls_pemfile` and verifies the
///    private key's derived SPKI matches the leaf certificate's SPKI.
/// 2. Parses leaf X.509 metadata: requires `!is_expired`, valid `notBefore`,
///    SAN containing `"home.iyou.me"`, and (unless `force == true`) strictly
///    newer `notAfter` than any existing non-expired `production.crt`.
/// 3. If `minisign_sig` is present (or `require_signature == true`), verifies
///    the Minisign signature over canonical `"{cert_pem}\0{key_pem}"` against
///    the updater public key (`A4A90C6E8E5ED7EA`).
/// 4. Atomically writes `production.crt` and `production.key` (`0600` on Unix)
///    via `.tmp` files + rename.
pub fn install_verified_cert_bundle_in_dir(
    cert_dir: &Path,
    bundle: &OtaCertBundlePayload,
    force: bool,
    require_signature: bool,
) -> Result<X509Metadata, String> {
    install_verified_cert_bundle_in_dir_with_pubkey_at(
        cert_dir,
        bundle,
        force,
        require_signature,
        OTA_MINISIGN_PUBKEY_B64,
        now_unix_secs(),
    )
}

fn install_verified_cert_bundle_in_dir_with_pubkey_at(
    cert_dir: &Path,
    bundle: &OtaCertBundlePayload,
    force: bool,
    require_signature: bool,
    minisign_pubkey: &str,
    now_unix: i64,
) -> Result<X509Metadata, String> {
    // 1. Parse PEM certificate chain and private key via rustls_pemfile.
    let mut cert_reader = BufReader::new(bundle.cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Invalid OTA certificate PEM: {}", e))?;
    if certs.is_empty() {
        return Err("OTA certificate bundle contains no X.509 certificates".to_string());
    }

    let mut key_reader = BufReader::new(bundle.key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("Invalid OTA private key PEM: {}", e))?
        .ok_or_else(|| "OTA certificate bundle contains no private key material".to_string())?;

    // Verify private key's public key (SPKI) matches the leaf certificate's SPKI.
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("OTA private key rejected by rustls crypto provider: {}", e))?;
    let certified = tokio_rustls::rustls::sign::CertifiedKey::new(certs.clone(), signing_key);
    certified
        .keys_match()
        .map_err(|_| "OTA private key SPKI does not match leaf certificate SPKI".to_string())?;

    // 2. Parse leaf X.509 metadata and enforce validity, SAN, and monotonicity.
    let meta = parse_x509_metadata(certs[0].as_ref())?;
    if now_unix >= meta.not_after_unix {
        return Err(format!(
            "OTA certificate is already expired (notAfter={})",
            meta.expires_at_rfc3339
        ));
    }
    if now_unix + NOT_BEFORE_SKEW_SECS < meta.not_before_unix {
        return Err(format!(
            "OTA certificate is not yet valid (notBefore={})",
            format_unix_rfc3339(meta.not_before_unix)
        ));
    }
    let has_home_san = meta
        .san_dns
        .iter()
        .any(|dns| dns.eq_ignore_ascii_case("home.iyou.me"));
    if !has_home_san {
        return Err("OTA certificate SANs must include 'home.iyou.me'".to_string());
    }

    let cert_path = cert_dir.join(RUNTIME_CERT_FILE);
    let key_path = cert_dir.join(RUNTIME_KEY_FILE);
    if !force && cert_path.exists() && key_path.exists() {
        if let Ok((_c, _k, existing_meta)) =
            parse_runtime_certs_with_metadata(&cert_path, &key_path, now_unix)
        {
            if meta.not_after_unix <= existing_meta.not_after_unix {
                return Err(format!(
                    "OTA certificate notAfter ({}) is not newer than installed certificate ({})",
                    meta.expires_at_rfc3339, existing_meta.expires_at_rfc3339
                ));
            }
        }
    }

    // 3. Verify Minisign signature over canonical `"{cert_pem}\0{key_pem}"` when
    //    present or explicitly required.
    let sig_opt = bundle
        .minisign_sig
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if require_signature && sig_opt.is_none() {
        return Err("OTA certificate bundle missing required Minisign signature".to_string());
    }
    if let Some(sig_str) = sig_opt {
        let mut canonical = Vec::with_capacity(bundle.cert_pem.len() + 1 + bundle.key_pem.len());
        canonical.extend_from_slice(bundle.cert_pem.as_bytes());
        canonical.push(0u8);
        canonical.extend_from_slice(bundle.key_pem.as_bytes());
        verify_minisign_signature(minisign_pubkey, sig_str, &canonical)?;
    }

    // 4. Atomically write production.key (0600 on Unix) and production.crt via
    //    temporary files + rename so existing files are never partially overwritten.
    std::fs::create_dir_all(cert_dir)
        .map_err(|e| format!("Failed to create certs directory {}: {}", cert_dir.display(), e))?;
    let key_tmp = cert_dir.join(format!("{}.tmp", RUNTIME_KEY_FILE));
    let cert_tmp = cert_dir.join(format!("{}.tmp", RUNTIME_CERT_FILE));

    write_file_mode(&key_tmp, bundle.key_pem.as_bytes(), true)?;
    if let Err(e) = std::fs::write(&cert_tmp, bundle.cert_pem.as_bytes()) {
        let _ = std::fs::remove_file(&key_tmp);
        return Err(format!("Failed to stage {}: {}", cert_tmp.display(), e));
    }
    if let Err(e) = std::fs::rename(&key_tmp, &key_path) {
        let _ = std::fs::remove_file(&key_tmp);
        let _ = std::fs::remove_file(&cert_tmp);
        return Err(format!("Failed to install {}: {}", key_path.display(), e));
    }
    if let Err(e) = std::fs::rename(&cert_tmp, &cert_path) {
        let _ = std::fs::remove_file(&cert_tmp);
        return Err(format!("Failed to install {}: {}", cert_path.display(), e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }

    clear_ota_warning(cert_dir);
    Ok(meta)
}

/// Returns `true` ONLY when `production.crt` already exists on disk and either
/// it is expired or its remaining validity is less than `OTA_CERT_RENEWAL_THRESHOLD_SECS`
/// (20 days).
pub fn needs_ota_production_refresh_in_dir(cert_dir: &Path, now_unix: i64) -> bool {
    let cert_path = cert_dir.join(RUNTIME_CERT_FILE);
    if !cert_path.exists() {
        return false;
    }
    let key_path = cert_dir.join(RUNTIME_KEY_FILE);
    if !key_path.exists() {
        return true;
    }
    match parse_runtime_certs_with_metadata(&cert_path, &key_path, now_unix) {
        Ok((_certs, _key, meta)) => {
            let remaining = meta.not_after_unix.saturating_sub(now_unix);
            remaining < OTA_CERT_RENEWAL_THRESHOLD_SECS as i64
        }
        Err(RuntimeCertError::Expired { .. }) => true,
        Err(RuntimeCertError::Other(_)) => false,
    }
}

/// Fetch, verify, atomically install, and hot-reload an OTA TLS certificate bundle.
/// Network or verification errors fail gracefully, recording a diagnostic warning
/// in `TlsStatus` without disrupting existing TLS listeners.
pub async fn refresh_ota_cert_bundle(
    app: &tauri::AppHandle,
    force: bool,
) -> Result<TlsStatus, String> {
    use tauri::{Emitter, Manager};

    let cert_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("Cannot resolve certs directory: {}", e))?
        .join("certs");

    if !force && !needs_ota_production_refresh_in_dir(&cert_dir, now_unix_secs()) {
        return Ok(check_tls_status_in_dir(&cert_dir));
    }

    let prefs = crate::load_preferences(app);
    let url = prefs
        .ota_cert_bundle_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OTA_CERT_BUNDLE_URL)
        .to_string();

    let is_https = url.starts_with("https://");
    let is_loopback_http = cfg!(debug_assertions)
        && (url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost"));
    if !is_https && !is_loopback_http {
        let msg = format!("OTA TLS bundle URL must use HTTPS (got '{}')", url);
        set_ota_warning(&cert_dir, msg.clone());
        let status = check_tls_status_in_dir(&cert_dir);
        let _ = app.emit("tls://status-changed", &status);
        return Err(msg);
    }

    let fetch_result: Result<OtaCertBundlePayload, String> = async {
        let client = crate::network::build_outbound_http_client(
            &url,
            &prefs,
            Duration::from_secs(15),
        )
        .map_err(|e| format!("OTA TLS HTTP client init failed: {}", e))?;
        let resp = client
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| format!("OTA TLS bundle fetch failed: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!(
                "OTA TLS bundle endpoint returned HTTP {}",
                resp.status().as_u16()
            ));
        }
        let body = resp
            .text()
            .await
            .map_err(|e| format!("Failed to read OTA TLS bundle response: {}", e))?;
        serde_json::from_str::<OtaCertBundlePayload>(&body)
            .map_err(|e| format!("Invalid OTA TLS bundle JSON: {}", e))
    }
    .await;

    let payload = match fetch_result {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("[WARN] TLS OTA refresh: {}", msg);
            set_ota_warning(&cert_dir, msg.clone());
            let status = check_tls_status_in_dir(&cert_dir);
            let _ = app.emit("tls://status-changed", &status);
            return Err(msg);
        }
    };

    if let Err(msg) = install_verified_cert_bundle_in_dir(&cert_dir, &payload, force, false) {
        eprintln!("[WARN] TLS OTA verification failed: {}", msg);
        set_ota_warning(&cert_dir, msg.clone());
        let status = check_tls_status_in_dir(&cert_dir);
        let _ = app.emit("tls://status-changed", &status);
        return Err(msg);
    }

    reload_live_tls(app)
}

#[tauri::command]
pub async fn refresh_tls_cert_bundle(
    app: tauri::AppHandle,
    force: Option<bool>,
) -> Result<TlsStatus, String> {
    let force_flag = force.unwrap_or(false);
    if force_flag && crate::enclave_is_locked(&app) {
        return Err(
            "ERR_ENCLAVE_LOCKED: Unlock iyou_home before forcing a TLS bundle refresh".to_string(),
        );
    }
    refresh_ota_cert_bundle(&app, force_flag).await
}

/// Lightweight background OTA renewal loop: runs once on startup and every
/// 7 days while unlocked, ONLY when `production.crt` already exists on disk
/// and is expired or has `< 20` days remaining.
pub async fn start_ota_cert_refresh_loop(app: tauri::AppHandle) {
    use tauri::Manager;
    let check_once = |handle: tauri::AppHandle| async move {
        let cert_dir = match handle.path().app_local_data_dir() {
            Ok(d) => d.join("certs"),
            Err(_) => return,
        };
        if needs_ota_production_refresh_in_dir(&cert_dir, now_unix_secs()) {
            let _ = refresh_ota_cert_bundle(&handle, false).await;
        }
    };

    // Startup check (graceful no-op unless production.crt exists & needs renewal).
    check_once(app.clone()).await;

    let mut interval =
        tokio::time::interval(Duration::from_secs(OTA_CERT_BACKGROUND_CHECK_INTERVAL_SECS));
    interval.tick().await; // consume immediate initial tick
    loop {
        interval.tick().await;
        if !crate::enclave_is_locked(&app) {
            check_once(app.clone()).await;
        }
    }
}

enum RuntimeCertError {
    Expired { meta: X509Metadata },
    Other(String),
}

fn parse_runtime_certs_with_metadata(
    cert_path: &Path,
    key_path: &Path,
    now_unix: i64,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, X509Metadata), RuntimeCertError> {
    let mut cert_file = BufReader::new(std::fs::File::open(cert_path).map_err(|e| {
        RuntimeCertError::Other(format!(
            "Unreadable TLS certificate {}: {}",
            cert_path.display(),
            e
        ))
    })?);
    let mut key_file = BufReader::new(std::fs::File::open(key_path).map_err(|e| {
        RuntimeCertError::Other(format!(
            "Unreadable TLS private key {}: {}",
            key_path.display(),
            e
        ))
    })?);

    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            RuntimeCertError::Other(format!(
                "Corrupt TLS certificate PEM {}: {}",
                cert_path.display(),
                e
            ))
        })?;
    if certs.is_empty() {
        return Err(RuntimeCertError::Other(format!(
            "No certificates found in {}",
            cert_path.display()
        )));
    }

    let key = rustls_pemfile::private_key(&mut key_file)
        .map_err(|e| {
            RuntimeCertError::Other(format!(
                "Corrupt TLS private key PEM {}: {}",
                key_path.display(),
                e
            ))
        })?
        .ok_or_else(|| {
            RuntimeCertError::Other(format!("No private key material in {}", key_path.display()))
        })?;

    let meta = parse_x509_metadata(certs[0].as_ref()).map_err(RuntimeCertError::Other)?;
    if now_unix >= meta.not_after_unix {
        return Err(RuntimeCertError::Expired { meta });
    }
    if now_unix < meta.not_before_unix {
        return Err(RuntimeCertError::Other(format!(
            "TLS certificate {} is not valid until {}",
            cert_path.display(),
            format_unix_rfc3339(meta.not_before_unix)
        )));
    }

    Ok((certs, key, meta))
}

/// Generate an ephemeral self-signed certificate authority for loopback
/// binding (`home.iyou.me`, `localhost`, `127.0.0.1`, `::1`).
///
/// **SEC-002 invariant: this is an in-memory-only identity.** The keypair is
/// minted with `rcgen::KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)`
/// (CSPRNG-backed), used to build a `ServerConfig` that the caller holds for
/// the process lifetime, and then dropped. It is never written to disk, never
/// persisted, never exported, and never embedded in a build artifact.
pub fn generate_ephemeral_certs(
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let (certs, key, _meta) = generate_ephemeral_certs_with_metadata()?;
    Ok((certs, key))
}

fn generate_ephemeral_certs_with_metadata(
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, X509Metadata), String> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("Ephemeral key generation failed: {}", e))?;

    let now = now_unix_secs();
    let mut params = rcgen::CertificateParams::new(vec![
        "home.iyou.me".to_string(),
        "localhost".to_string(),
    ])
    .map_err(|e| format!("Ephemeral certificate params failed: {}", e))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "iyou-home Local Authority");
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    apply_validity_window(
        &mut params,
        now - NOT_BEFORE_SKEW_SECS,
        now + EPHEMERAL_LEAF_TTL_SECS,
    )?;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("Ephemeral self-signing failed: {}", e))?;

    let leaf_der = CertificateDer::from(cert.der().to_vec());
    let meta = parse_x509_metadata(leaf_der.as_ref())?;
    let certs = vec![leaf_der];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    println!(
        "TLS: using ephemeral self-signed local authority (in-memory only, 24h TTL, spki={})",
        &meta.spki_sha256[..16]
    );
    Ok((certs, key, meta))
}

/// Resolve TLS assets at runtime (SEC-002).
///
/// Priority order:
/// 1. Valid, unexpired `{cert_dir}/production.{crt,key}`. Incomplete or corrupt
///    pairs fail closed. Expired production certs log a warning and fall back
///    cleanly to (2) or (3).
/// 2. Per-device Local Root CA (`{cert_dir}/local_ca.{crt,key}`) minting an
///    in-memory 24h ephemeral leaf (`home.iyou.me`, `localhost`, `127.0.0.1`,
///    `::1`).
/// 3. Zero-disk in-memory self-signed fallback (never creates directories or
///    writes keys).
pub fn resolve_tls_assets(
    cert_dir: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    resolve_tls_assets_at(cert_dir, now_unix_secs())
}

pub fn resolve_tls_assets_at(
    cert_dir: &Path,
    now_unix: i64,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    #[cfg(all(debug_assertions, not(test)))]
    {
        // Developer convenience ONLY (never compiled into release builds):
        // if the operator has placed valid, unexpired dev certs in the repo's
        // `certs/` directory, stage them into the runtime directory.
        let cert_dest = cert_dir.join(RUNTIME_CERT_FILE);
        let key_dest = cert_dir.join(RUNTIME_KEY_FILE);
        if !cert_dest.exists() || !key_dest.exists() {
            let repo_cert_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("certs");
            let repo_cert = repo_cert_dir.join(RUNTIME_CERT_FILE);
            let repo_key = repo_cert_dir.join(RUNTIME_KEY_FILE);
            let repo_key_is_usable = std::fs::metadata(&repo_key)
                .map(|m| m.len() > 0)
                .unwrap_or(false);
            if repo_cert.exists()
                && repo_key_is_usable
                && parse_runtime_certs_with_metadata(&repo_cert, &repo_key, now_unix).is_ok()
            {
                let _ = std::fs::create_dir_all(cert_dir);
                let _ = std::fs::copy(&repo_cert, &cert_dest);
                let _ = std::fs::copy(&repo_key, &key_dest);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&key_dest, std::fs::Permissions::from_mode(0o600));
                    let _ = std::fs::set_permissions(&cert_dest, std::fs::Permissions::from_mode(0o600));
                }
                eprintln!(
                    "TLS: staged dev certs from {} to {:?}",
                    repo_cert_dir.display(),
                    cert_dir
                );
            }
        }
    }

    let cert_path = cert_dir.join(RUNTIME_CERT_FILE);
    let key_path = cert_dir.join(RUNTIME_KEY_FILE);
    let has_cert = cert_path.exists();
    let has_key = key_path.exists();

    if has_cert || has_key {
        // A half-provisioned directory is a configuration error, not a fallback trigger.
        if !has_cert || !has_key {
            return Err(format!(
                "TLS configuration incomplete in {}: both {} and {} must be present",
                cert_dir.display(),
                RUNTIME_CERT_FILE,
                RUNTIME_KEY_FILE
            ));
        }
        if let Some(warn) = enforce_or_warn_key_permissions(&key_path) {
            eprintln!("[WARN] TLS: {}", warn);
        }
        match parse_runtime_certs_with_metadata(&cert_path, &key_path, now_unix) {
            Ok((certs, key, meta)) => {
                println!(
                    "TLS: loading operator-provisioned certificates from {} (expires={})",
                    cert_dir.display(),
                    meta.expires_at_rfc3339
                );
                record_active_leaf_snapshot(cert_dir, "production", &meta);
                return Ok((certs, key));
            }
            Err(RuntimeCertError::Expired { meta }) => {
                eprintln!(
                    "[WARN] TLS: operator certificate {} expired at {} — falling back cleanly to local enclave TLS",
                    cert_path.display(),
                    meta.expires_at_rfc3339
                );
                // Fall through cleanly to Local Root CA or ephemeral self-signed fallback.
            }
            Err(RuntimeCertError::Other(e)) => {
                return Err(e);
            }
        }
    }

    // 2. Per-device Local Root CA -> 24h in-memory ephemeral leaf.
    let local_ca = LocalCaManager::new(cert_dir.to_path_buf());
    if local_ca.has_local_ca() {
        match local_ca.mint_ephemeral_leaf() {
            Ok((certs, key, leaf_meta)) => {
                record_active_leaf_snapshot(cert_dir, "local_ca_ephemeral", &leaf_meta);
                return Ok((certs, key));
            }
            Err(e) => {
                eprintln!(
                    "[WARN] TLS: Local Enclave CA failed to mint ephemeral leaf ({}); falling back to self-signed ephemeral cert",
                    e
                );
            }
        }
    }

    // 3. Default: ephemeral in-memory self-signed authority. No directory is
    //    created and no key material is persisted (SEC-002).
    let (certs, key, meta) = generate_ephemeral_certs_with_metadata()?;
    record_active_leaf_snapshot(cert_dir, "ephemeral_untrusted", &meta);
    Ok((certs, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;

    fn temp_cert_dir(label: &str) -> PathBuf {
        let dir = temp_dir().join(format!("iyou_certs_{}_{}", label, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("Should create cert dir");
        dir
    }

    #[test]
    fn test_ephemeral_generation_yields_parseable_identity_and_ipv6_san() {
        let (certs, key) = generate_ephemeral_certs().expect("Should generate");
        assert!(!certs.is_empty());

        match &key {
            PrivateKeyDer::Pkcs8(pkcs8) => {
                assert!(!pkcs8.secret_pkcs8_der().is_empty());
            }
            other => panic!("Expected PKCS#8 key, got {:?}", other),
        }

        let meta = parse_x509_metadata(certs[0].as_ref()).expect("Parse X.509 metadata");
        assert!(meta.san_dns.contains(&"home.iyou.me".to_string()));
        assert!(meta.san_dns.contains(&"localhost".to_string()));
        assert!(meta.san_ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(
            meta.san_ips.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
            "Ephemeral self-signed cert must include IP:::1 SAN"
        );
        assert_eq!(meta.spki_sha256.len(), 64);

        // Two generations produce distinct identities and distinct SPKI digests.
        let (certs2, _) = generate_ephemeral_certs().expect("Second generation");
        assert_ne!(certs[0], certs2[0], "Ephemeral identities must be unique per launch");
        let meta2 = parse_x509_metadata(certs2[0].as_ref()).expect("Parse second cert");
        assert_ne!(meta.spki_sha256, meta2.spki_sha256);
    }

    #[test]
    fn test_local_ca_generation_and_ephemeral_leaf_sans_and_rotation() {
        let dir = temp_cert_dir("local_ca");
        let mgr = LocalCaManager::new(dir.clone());

        let ca_meta = mgr.generate_and_persist_ca().expect("Local CA generation must succeed");
        assert!(mgr.ca_cert_path().exists());
        assert!(mgr.ca_key_path().exists());
        assert_eq!(ca_meta.spki_sha256.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(mgr.ca_key_path())
                .expect("CA key metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "local_ca.key must have strict 0600 permissions");
        }

        // Resolve TLS assets should automatically select Local CA -> 24h ephemeral leaf chain.
        let (chain1, _key1) = resolve_tls_assets(&dir).expect("Local CA resolution must succeed");
        assert_eq!(chain1.len(), 2, "Chain must contain [ephemeral leaf, local CA]");

        let leaf1_meta = parse_x509_metadata(chain1[0].as_ref()).expect("Parse leaf 1");
        assert!(leaf1_meta.san_dns.contains(&"home.iyou.me".to_string()));
        assert!(leaf1_meta.san_dns.contains(&"localhost".to_string()));
        assert!(leaf1_meta.san_ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(
            leaf1_meta.san_ips.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
            "CA-signed leaf must include IP:::1 SAN"
        );
        // Validity should be ~24h (86400s + 300s skew cushion = 86700s).
        let ttl = leaf1_meta.not_after_unix - leaf1_meta.not_before_unix;
        assert!(
            (86_000..=87_500).contains(&ttl),
            "Leaf TTL must be ~24h, got {}s",
            ttl
        );
        // Leaf SPKI must differ from CA SPKI (ephemeral leaf keypair).
        assert_ne!(leaf1_meta.spki_sha256, ca_meta.spki_sha256);

        // Status must report `local_ca_ephemeral` with active leaf SPKI.
        let status = check_tls_status_in_dir(&dir);
        assert!(!status.is_production_cert);
        assert_eq!(status.cert_mode, "local_ca_ephemeral");
        assert!(!status.is_expired);
        assert_eq!(status.spki_sha256, leaf1_meta.spki_sha256);
        assert!(status.expires_at.is_some());

        // Subsequent launch rotates the ephemeral leaf keypair in memory.
        let (chain2, _key2) = resolve_tls_assets(&dir).expect("Second Local CA resolution");
        let leaf2_meta = parse_x509_metadata(chain2[0].as_ref()).expect("Parse leaf 2");
        assert_ne!(
            leaf1_meta.spki_sha256, leaf2_meta.spki_sha256,
            "Each launch must rotate the ephemeral leaf keypair"
        );
        // Leaf private key must NEVER be written to disk.
        assert!(!dir.join("leaf.key").exists());
        assert!(!dir.join(RUNTIME_KEY_FILE).exists());

        clear_active_leaf_snapshot(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_expired_production_cert_rejected_and_falls_back_cleanly() {
        let dir = temp_cert_dir("expired_prod");

        // Mint a deliberately expired certificate (valid 2020-01-01 to 2020-01-02).
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["home.iyou.me".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 2);
        let expired_cert = params.self_signed(&key_pair).unwrap();

        std::fs::write(dir.join(RUNTIME_CERT_FILE), expired_cert.pem()).unwrap();
        std::fs::write(dir.join(RUNTIME_KEY_FILE), key_pair.serialize_pem()).unwrap();

        // 1. Without Local CA: must NEVER report is_production_cert=true; must flag is_expired=true and fall back to ephemeral_untrusted.
        let status = check_tls_status_in_dir(&dir);
        assert!(!status.is_production_cert, "Expired cert must never report as valid production TLS");
        assert!(status.is_expired, "Expired cert must set is_expired=true");
        assert_eq!(status.cert_mode, "ephemeral_untrusted");
        assert!(
            status.warning.as_deref().unwrap_or("").contains("expired"),
            "Warning must explain expiry, got: {:?}",
            status.warning
        );

        // resolve_tls_assets must fall back to a fresh unexpired ephemeral cert instead of serving the expired cert.
        let (fallback_certs, _fallback_key) = resolve_tls_assets(&dir).expect("Must fall back cleanly");
        assert_ne!(fallback_certs[0].as_ref(), expired_cert.der().as_ref());
        let fallback_meta = parse_x509_metadata(fallback_certs[0].as_ref()).unwrap();
        assert!(fallback_meta.not_after_unix > now_unix_secs());

        // 2. With Local CA provisioned: expired production cert falls back cleanly to local_ca_ephemeral.
        let mgr = LocalCaManager::new(dir.clone());
        mgr.generate_and_persist_ca().unwrap();
        let (ca_chain, _) = resolve_tls_assets(&dir).expect("Must fall back to Local CA");
        assert_eq!(ca_chain.len(), 2);
        let status_ca = check_tls_status_in_dir(&dir);
        assert!(!status_ca.is_production_cert);
        assert!(status_ca.is_expired);
        assert_eq!(status_ca.cert_mode, "local_ca_ephemeral");
        assert!(status_ca.warning.as_deref().unwrap_or("").contains("expired"));

        clear_active_leaf_snapshot(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_spki_sha256_matches_keypair_public_key_der() {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["home.iyou.me".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();

        let meta = parse_x509_metadata(cert.der().as_ref()).expect("Parse X.509");
        let expected_spki_sha256 = hex::encode(Sha256::digest(key_pair.public_key_der()));
        assert_eq!(
            meta.spki_sha256, expected_spki_sha256,
            "Extracted SPKI SHA-256 must match SHA-256 of SubjectPublicKeyInfo DER bytes"
        );
    }

    #[test]
    fn test_empty_cert_dir_generates_ephemeral_in_memory() {
        let dir = temp_cert_dir("empty");
        let (certs, key) =
            resolve_tls_assets(&dir).expect("Empty dir should yield an ephemeral identity");
        assert!(!certs.is_empty(), "Should have generated a certificate");
        assert!(matches!(key, PrivateKeyDer::Pkcs8(_)), "Ephemeral key must be PKCS#8");

        assert!(
            !dir.join(RUNTIME_CERT_FILE).exists(),
            "Ephemeral certificates must NEVER be written to disk"
        );
        assert!(
            !dir.join(RUNTIME_KEY_FILE).exists(),
            "Ephemeral private keys must NEVER be written to disk"
        );

        clear_active_leaf_snapshot(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_nonexistent_cert_dir_yields_ephemeral_and_writes_nothing() {
        let dir = temp_cert_dir("absent").join("nested").join("certs");
        assert!(!dir.exists());

        let (certs, _) = resolve_tls_assets(&dir).expect("Absent dir should fall back to ephemeral");
        assert!(!certs.is_empty());
        assert!(
            !dir.exists(),
            "Resolution must not create the cert directory on the ephemeral path"
        );

        clear_active_leaf_snapshot(&dir);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn test_no_private_key_is_embedded_at_compile_time() {
        let embed_bytes = format!("include_{}!", "bytes");
        let embed_str = format!("include_{}!", "str");
        let pem_headers = [
            ["BEGIN", "PRIVATE KEY"].join(" "),
            ["BEGIN", "RSA PRIVATE KEY"].join(" "),
            ["BEGIN", "EC PRIVATE KEY"].join(" "),
            ["BEGIN", "OPENSSH PRIVATE KEY"].join(" "),
        ];
        let key_shaped = [".key", ".pem", "PRIVATE"];

        let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders: Vec<String> = Vec::new();
        let mut stack = vec![src_root.clone()];

        while let Some(dir) = stack.pop() {
            let entries = std::fs::read_dir(&dir)
                .unwrap_or_else(|e| panic!("Cannot scan {:?}: {}", dir, e));
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let source = std::fs::read_to_string(&path).expect("Read source");
                for (n, line) in source.lines().enumerate() {
                    let trimmed = line.trim_start();
                    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
                        continue;
                    }
                    let embeds = line.contains(&embed_bytes) || line.contains(&embed_str);
                    let literal_pem = pem_headers.iter().any(|h| line.contains(h));
                    let targets_key_material = key_shaped.iter().any(|k| line.contains(k));
                    if literal_pem || (embeds && targets_key_material) {
                        offenders.push(format!(
                            "{}:{}: {}",
                            path.strip_prefix(&src_root).unwrap_or(&path).display(),
                            n + 1,
                            line.trim()
                        ));
                    }
                }
            }
        }

        assert!(
            offenders.is_empty(),
            "SEC-002 violation: compile-time key material reintroduced:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn test_half_provisioned_cert_dir_fails_closed() {
        let dir = temp_cert_dir("half");

        std::fs::write(dir.join(RUNTIME_KEY_FILE), b"junk").expect("Write key");
        let err = resolve_tls_assets(&dir).err().expect("Must fail closed");
        assert!(err.contains("incomplete"), "Got: {}", err);

        std::fs::remove_file(dir.join(RUNTIME_KEY_FILE)).expect("Remove key");
        std::fs::write(dir.join(RUNTIME_CERT_FILE), b"junk").expect("Write cert");
        let err = resolve_tls_assets(&dir).err().expect("Must fail closed");
        assert!(err.contains("incomplete"), "Got: {}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupt_runtime_certs_fail_closed() {
        let dir = temp_cert_dir("corrupt");
        std::fs::write(dir.join(RUNTIME_CERT_FILE), b"not a pem at all")
            .expect("Write corrupt cert");
        std::fs::write(dir.join(RUNTIME_KEY_FILE), b"\x00\xFFgarbage").expect("Write corrupt key");

        let err = resolve_tls_assets(&dir).err().expect("Corrupt certs must fail closed");
        assert!(err.contains("Corrupt") || err.contains("No "), "Got: {}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_runtime_domain_certs_load_from_disk() {
        let dir = temp_cert_dir("runtime");

        let key_pair = rcgen::KeyPair::generate().expect("Generate key pair");
        let params = rcgen::CertificateParams::new(vec!["home.iyou.me".to_string()])
            .expect("Params");
        let cert = params.self_signed(&key_pair).expect("Self-sign");
        std::fs::write(dir.join(RUNTIME_CERT_FILE), cert.pem()).expect("Write cert pem");
        std::fs::write(dir.join(RUNTIME_KEY_FILE), key_pair.serialize_pem())
            .expect("Write key pem");

        let (certs, _key) =
            resolve_tls_assets(&dir).expect("Runtime certs should load");
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), cert.der().as_ref(), "Round-trip must be byte-identical");

        clear_active_leaf_snapshot(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tls_status_resolution() {
        let dir = temp_cert_dir("status_test");

        let status = check_tls_status_in_dir(&dir);
        assert!(!status.is_production_cert);
        assert_eq!(status.domain, "home.iyou.me");
        assert_eq!(status.cert_path, "ephemeral (in-memory)");
        assert_eq!(status.cert_mode, "ephemeral_untrusted");
        assert!(!status.is_expired);

        let key_pair = rcgen::KeyPair::generate().expect("Generate key pair");
        let params = rcgen::CertificateParams::new(vec!["home.iyou.me".to_string()]).expect("Params");
        let cert = params.self_signed(&key_pair).expect("Self-sign");
        std::fs::write(dir.join(RUNTIME_CERT_FILE), cert.pem()).expect("Write cert");
        std::fs::write(dir.join(RUNTIME_KEY_FILE), key_pair.serialize_pem()).expect("Write key");

        let status = check_tls_status_in_dir(&dir);
        assert!(status.is_production_cert);
        assert_eq!(status.cert_mode, "production");
        assert!(!status.is_expired);
        assert!(status.expires_at.is_some());
        assert_eq!(status.spki_sha256.len(), 64);
        assert!(status.cert_path.ends_with(RUNTIME_CERT_FILE));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tls_status_reports_half_provisioned_state_honestly() {
        let dir = temp_cert_dir("status_half");

        std::fs::write(dir.join(RUNTIME_KEY_FILE), b"junk").expect("Write key");
        let status = check_tls_status_in_dir(&dir);
        assert!(!status.is_production_cert);
        assert!(
            status.cert_path.contains("incomplete"),
            "Half-provisioned state must be reported, got: {}",
            status.cert_path
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_test_cert_bundle(
        sans: Vec<String>,
        not_before: i64,
        not_after: i64,
    ) -> (String, String, X509Metadata) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("Generate ECDSA P-256 key");
        let mut params = rcgen::CertificateParams::new(sans).expect("Cert params");
        apply_validity_window(&mut params, not_before, not_after).expect("Validity window");
        let cert = params.self_signed(&kp).expect("Self-sign test cert");
        let meta = parse_x509_metadata(cert.der().as_ref()).expect("Parse test cert meta");
        (cert.pem(), kp.serialize_pem(), meta)
    }

    fn sign_test_minisign(
        signing_key: &ed25519_dalek::SigningKey,
        key_id: [u8; 8],
        message: &[u8],
        prehashed: bool,
    ) -> (String, String) {
        use ed25519_dalek::Signer as _;

        // Build base64-encoded minisign public key file matching tauri.conf.json format.
        let mut pub_raw = Vec::with_capacity(42);
        pub_raw.extend_from_slice(b"Ed");
        pub_raw.extend_from_slice(&key_id);
        pub_raw.extend_from_slice(signing_key.verifying_key().as_bytes());
        let pub_text = format!(
            "untrusted comment: minisign public key: TEST\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(&pub_raw)
        );
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(pub_text.as_bytes());

        // Build base64-encoded 4-line minisign signature.
        let sig_bytes = if prehashed {
            let digest = blake2b_512(message);
            signing_key.sign(&digest).to_bytes()
        } else {
            signing_key.sign(message).to_bytes()
        };
        let mut sig_raw = Vec::with_capacity(74);
        sig_raw.extend_from_slice(if prehashed { b"ED" } else { b"Ed" });
        sig_raw.extend_from_slice(&key_id);
        sig_raw.extend_from_slice(&sig_bytes);

        let trusted_comment = "timestamp:1760000000\tfile:home.iyou.me.bundle";
        let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
        global_msg.extend_from_slice(&sig_bytes);
        global_msg.extend_from_slice(trusted_comment.as_bytes());
        let global_sig = signing_key.sign(&global_msg).to_bytes();

        let sig_text = format!(
            "untrusted comment: signature from iyou test key\n{}\ntrusted comment: {}\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(&sig_raw),
            trusted_comment,
            base64::engine::general_purpose::STANDARD.encode(&global_sig),
        );
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig_text.as_bytes());
        (pub_b64, sig_b64)
    }

    #[test]
    fn test_blake2b_512_rfc7693_vector_and_minisign_pubkey_parse() {
        let digest = blake2b_512(b"abc");
        assert_eq!(
            hex::encode(digest),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        // Embedded tauri.conf.json updater public key must parse cleanly with key ID A4A90C6E8E5ED7EA.
        let (key_id, _vk) = parse_minisign_pubkey(OTA_MINISIGN_PUBKEY_B64)
            .expect("Embedded updater minisign pubkey must parse");
        assert_eq!(u64::from_le_bytes(key_id), 0xA4A9_0C6E_8E5E_D7EA);
    }

    #[test]
    fn test_ota_cert_bundle_installer_validates_and_fails_closed_without_overwriting() {
        let dir = temp_cert_dir("ota_bundle_install");
        let now = now_unix_secs();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
        let key_id = 0xA4A9_0C6E_8E5E_D7EAu64.to_le_bytes();

        // 1. Valid bundle signed with Minisign ("ED" prehashed) installs cleanly with 0600 key perms.
        let (cert1_pem, key1_pem, meta1) = make_test_cert_bundle(
            vec!["home.iyou.me".to_string(), "localhost".to_string()],
            now - 3600,
            now + 60 * 24 * 3600,
        );
        let canonical1 = format!("{}\0{}", cert1_pem, key1_pem);
        let (pub_b64, sig1_b64) = sign_test_minisign(&signing_key, key_id, canonical1.as_bytes(), true);
        let valid_bundle = OtaCertBundlePayload {
            cert_pem: cert1_pem.clone(),
            key_pem: key1_pem.clone(),
            minisign_sig: Some(sig1_b64),
            expires_at_unix: Some(meta1.not_after_unix as u64),
        };

        let installed = install_verified_cert_bundle_in_dir_with_pubkey_at(
            &dir,
            &valid_bundle,
            false,
            true,
            &pub_b64,
            now,
        )
        .expect("Valid signed OTA bundle must install");
        assert_eq!(installed.spki_sha256, meta1.spki_sha256);
        assert_eq!(
            std::fs::read_to_string(dir.join(RUNTIME_CERT_FILE)).unwrap(),
            cert1_pem
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(RUNTIME_KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "production.key must have 0600 permissions");
        }
        // 60 days remaining > 20 day threshold -> no OTA refresh needed yet.
        assert!(!needs_ota_production_refresh_in_dir(&dir, now));
        // 15 days remaining < 20 day threshold -> OTA refresh needed.
        assert!(needs_ota_production_refresh_in_dir(
            &dir,
            meta1.not_after_unix - 15 * 24 * 3600
        ));

        // 2. Expired cert must be rejected without overwriting existing files.
        let (exp_cert, exp_key, _) = make_test_cert_bundle(
            vec!["home.iyou.me".to_string()],
            now - 10 * 24 * 3600,
            now - 60,
        );
        let err = install_verified_cert_bundle_in_dir_with_pubkey_at(
            &dir,
            &OtaCertBundlePayload {
                cert_pem: exp_cert,
                key_pem: exp_key,
                minisign_sig: None,
                expires_at_unix: None,
            },
            true,
            false,
            &pub_b64,
            now,
        )
        .unwrap_err();
        assert!(err.contains("expired"), "Unexpected error: {}", err);

        // 3. Missing home.iyou.me SAN must be rejected.
        let (bad_san_cert, bad_san_key, _) = make_test_cert_bundle(
            vec!["evil.example.com".to_string()],
            now - 3600,
            now + 90 * 24 * 3600,
        );
        let err = install_verified_cert_bundle_in_dir_with_pubkey_at(
            &dir,
            &OtaCertBundlePayload {
                cert_pem: bad_san_cert,
                key_pem: bad_san_key,
                minisign_sig: None,
                expires_at_unix: None,
            },
            true,
            false,
            &pub_b64,
            now,
        )
        .unwrap_err();
        assert!(err.contains("home.iyou.me"), "Unexpected error: {}", err);

        // 4. Mismatched private key SPKI must be rejected.
        let (cert2_pem, _key2_pem, _) = make_test_cert_bundle(
            vec!["home.iyou.me".to_string()],
            now - 3600,
            now + 90 * 24 * 3600,
        );
        let err = install_verified_cert_bundle_in_dir_with_pubkey_at(
            &dir,
            &OtaCertBundlePayload {
                cert_pem: cert2_pem.clone(),
                key_pem: key1_pem.clone(),
                minisign_sig: None,
                expires_at_unix: None,
            },
            true,
            false,
            &pub_b64,
            now,
        )
        .unwrap_err();
        assert!(err.contains("SPKI"), "Unexpected error: {}", err);

        // 5. Invalid Minisign signature must be rejected.
        let (cert3_pem, key3_pem, _) = make_test_cert_bundle(
            vec!["home.iyou.me".to_string()],
            now - 3600,
            now + 90 * 24 * 3600,
        );
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]);
        let canonical3 = format!("{}\0{}", cert3_pem, key3_pem);
        let (_other_pub, bad_sig) = sign_test_minisign(&wrong_key, key_id, canonical3.as_bytes(), true);
        let err = install_verified_cert_bundle_in_dir_with_pubkey_at(
            &dir,
            &OtaCertBundlePayload {
                cert_pem: cert3_pem.clone(),
                key_pem: key3_pem.clone(),
                minisign_sig: Some(bad_sig),
                expires_at_unix: None,
            },
            false,
            true,
            &pub_b64,
            now,
        )
        .unwrap_err();
        assert!(err.contains("verification failed"), "Unexpected error: {}", err);

        // 6. Existing installed cert1 must remain completely untouched after all failed attempts.
        assert_eq!(
            std::fs::read_to_string(dir.join(RUNTIME_CERT_FILE)).unwrap(),
            cert1_pem,
            "Failed bundle installations must never overwrite existing production.crt"
        );

        clear_active_leaf_snapshot(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_live_tls_state_hot_reload_swaps_acceptor_and_updates_spki_snapshot() {
        let dir = temp_cert_dir("live_tls_hot_reload");
        let now = now_unix_secs();

        // Install initial production cert 1.
        let (cert1_pem, key1_pem, meta1) = make_test_cert_bundle(
            vec!["home.iyou.me".to_string()],
            now - 3600,
            now + 30 * 24 * 3600,
        );
        install_verified_cert_bundle_in_dir(
            &dir,
            &OtaCertBundlePayload {
                cert_pem: cert1_pem,
                key_pem: key1_pem,
                minisign_sig: None,
                expires_at_unix: None,
            },
            true,
            false,
        )
        .expect("Install cert 1");

        let live_tls = LiveTlsState::new();
        let acceptor1 = live_tls.get_or_init(&dir).expect("Init live acceptor 1");
        assert_eq!(
            read_active_leaf_snapshot(&dir).unwrap().spki_sha256,
            meta1.spki_sha256
        );

        // Install newer production cert 2 and hot-reload in place.
        let (cert2_pem, key2_pem, meta2) = make_test_cert_bundle(
            vec!["home.iyou.me".to_string()],
            now - 3600,
            now + 90 * 24 * 3600,
        );
        assert_ne!(meta1.spki_sha256, meta2.spki_sha256);
        install_verified_cert_bundle_in_dir(
            &dir,
            &OtaCertBundlePayload {
                cert_pem: cert2_pem,
                key_pem: key2_pem,
                minisign_sig: None,
                expires_at_unix: None,
            },
            false,
            false,
        )
        .expect("Install cert 2");

        let reloaded_status = live_tls.reload_from_dir(&dir).expect("Hot reload must succeed");
        let acceptor2 = live_tls.current().expect("Live acceptor 2 must exist");
        assert!(
            !Arc::ptr_eq(&acceptor1, &acceptor2),
            "LiveTlsState must swap to a fresh Arc<TlsAcceptor>"
        );
        assert_eq!(reloaded_status.cert_mode, "production");
        assert_eq!(reloaded_status.spki_sha256, meta2.spki_sha256);
        assert_eq!(
            read_active_leaf_snapshot(&dir).unwrap().spki_sha256,
            meta2.spki_sha256
        );

        clear_active_leaf_snapshot(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
