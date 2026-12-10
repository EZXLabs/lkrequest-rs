//! # lkprofile — TLS + HTTP/2 + HTTP/3 Fingerprint Profile Parser
//!
//! Parse raw TLS ClientHello bytes and HTTP/2 frame data into fingerprint
//! profiles usable by `lktls` and `lkrequest`. Inspect decrypted, reassembled
//! HTTP/3 control-stream prefixes with [`parse_h3_control_stream`].
//!
//! ## Two TLS Workflows
//!
//! [`extract_tls_profile`] produces editable profiles, original observations and
//! explicit review notes. A single capture cannot establish a shuffle policy,
//! padding distribution, ECH GREASE classification or encrypted ECH inner data.
//! The legacy [`build_tls_profile`] remains a best-effort compatibility helper.
//!
//! [`mirror_tls_client_hello`] instead prepares a strict initial upstream
//! ClientHello. All handshake bytes are preserved except real key-share public
//! bytes, which are generated with private keys retained by the TLS engine.
//! [`TlsMirrorScope::InitialRecords`] additionally preserves captured TLS record
//! headers and fragmentation. This does not cover later TLS messages, ciphertext,
//! TCP segmentation or HTTP. See the crate README for the full contract.
//!
//! ```rust
//! use lkprofile::{extract_tls_profile, mirror_tls_client_hello, TlsMirrorOptions};
//! use lktls::{handshake::client_hello::ClientHelloBuilder, profile::presets};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let source = ClientHelloBuilder::new(&presets::chrome_131(), "example.com").build()?;
//! let editable = extract_tls_profile("editable", &source.message)?;
//! assert!(!editable.requires_review.is_empty());
//! let mirror = mirror_tls_client_hello(
//!     "upstream", &source.message, "example.com", TlsMirrorOptions::default(),
//! )?;
//! let encoded = ClientHelloBuilder::new(mirror.profile(), "example.com").build()?;
//! assert!(!mirror.verify_outbound(&encoded.message)?.changed_offsets.is_empty());
//! # Ok(())
//! # }
//! ```
//!
//! Strict mirroring rejects unsupported state, including PSK, early data,
//! delegated credentials and QUIC. Real/unknown ECH requires rejection; confirmed
//! GREASE must be explicitly declared by the caller. HRR continuation is not
//! implemented. Preparation, output verification and a successful TLS handshake
//! are separate results. No schema version field is introduced.
//!
//! ## H2 Profile Conversion
//!
//! [`H2ProfileData`] uses serde attributes identical to `lkrequest::h2::H2Profile`,
//! enabling zero-friction conversion via `serde_json`:
//!
//! ```text
//! let value = serde_json::to_value(&h2_fingerprint.profile)?;
//! let h2_profile: lkrequest::h2::H2Profile = serde_json::from_value(value)?;
//! ```

pub mod client_hello;
pub mod error;
pub mod extract;
pub mod fingerprint;
pub mod h2;
pub mod h3;
pub mod mirror;

pub use extract::{
    extract_tls_profile, extract_tls_profile_from_parsed, extract_trust_anchor_ids,
    ProfileExtractionNote, TlsProfileExtraction,
};
pub use mirror::{
    mirror_tls_client_hello, AllowedTlsChange, TlsMirror, TlsMirrorError, TlsMirrorOptions,
    TlsMirrorReport, TlsMirrorScope, TlsMirrorVerification,
};

// Re-export primary types and functions
pub use client_hello::{
    build_tls_profile, is_grease_value, parse_client_hello, ParsedClientHello, ParsedExtension,
};
pub use error::ParseError;
pub use fingerprint::{
    collect_quic_fingerprint, collect_tls_fingerprint, collect_tls_fingerprint_from_bytes,
    compare_collected_fingerprints, CollectedFingerprint, FingerprintComparison,
    FingerprintFieldComparison, FingerprintFieldStatus, H3FingerprintInput,
    QuicFingerprintCollection, QuicFingerprintInput, QuicPacketizationFingerprint,
    TlsFingerprintCollection,
};
pub use h2::{
    h2_fingerprint_from_frames, h2_fingerprint_from_frames_no_preface, H2Fingerprint,
    H2HeadersPriority, H2PriorityConfig, H2PriorityFrame, H2ProfileData, H2PseudoHeaderId,
    H2Setting, H2SettingId, H2StreamDepPolicy,
};
pub use h3::{parse_h3_control_stream, H3ControlFrame, H3ControlStream, H3PriorityUpdate};

// Re-export extension extractors for advanced use
pub use client_hello::{
    extract_alpn_protocols, extract_compress_cert_algorithms, extract_delegated_credentials,
    extract_ec_point_formats, extract_key_share_curves, extract_record_size_limit,
    extract_signature_algorithms, extract_supported_groups, extract_supported_versions,
};
