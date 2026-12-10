//! Editable fingerprint extraction, with observations kept separate from assumptions.

use crate::{
    client_hello::{build_tls_profile, parse_client_hello},
    ParseError, ParsedClientHello,
};
use lktls::profile::types::{ExtensionSource, TlsProfile};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileExtractionNote {
    pub field: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsProfileExtraction {
    pub profile: TlsProfile,
    pub observed: ParsedClientHello,
    /// Policies not established by a single observation. Review before reuse.
    pub requires_review: Vec<ProfileExtractionNote>,
}

/// Extract a reusable, editable profile. This is not a strict mirror.
pub fn extract_tls_profile(name: &str, bytes: &[u8]) -> Result<TlsProfileExtraction, ParseError> {
    let parsed = parse_client_hello(bytes)?;
    Ok(extract_tls_profile_from_parsed(name, &parsed))
}

pub fn extract_tls_profile_from_parsed(
    name: &str,
    parsed: &ParsedClientHello,
) -> TlsProfileExtraction {
    let mut profile = build_tls_profile(name, parsed);
    let mut requires_review = vec![ProfileExtractionNote {
        field: "tls_client_hello_style/randomization/session_resumption".into(),
        reason: "A single ClientHello does not establish browser-family behavior, shuffle policy or resumption policy; defaults require review.".into(),
    }];
    for (observed, extension) in parsed.extensions.iter().zip(&mut profile.extensions) {
        if observed.extension_type == 0xca34 {
            if let Some(ids) = extract_trust_anchor_ids(&observed.data) {
                extension.source = ExtensionSource::TrustAnchorIds {
                    ids,
                    shuffle: false,
                };
                requires_review.push(ProfileExtractionNote { field: "trust_anchor_ids.shuffle".into(), reason: "Captured ID order is retained; cross-connection shuffle cannot be inferred from one sample.".into() });
            } else {
                requires_review.push(ProfileExtractionNote {
                    field: "trust_anchor_ids".into(),
                    reason: "Malformed ID vector retained as raw bytes for inspection.".into(),
                });
            }
        }
        if matches!(observed.extension_type, 21 | 43 | 0xfe0d | 35 | 41 | 42) {
            requires_review.push(ProfileExtractionNote {
                field: format!("extensions.0x{:04x}", observed.extension_type),
                reason: match observed.extension_type {
                    21 => "Padding presence does not establish a padding policy; the generated block-alignment default is inferred.",
                    43 => "The runtime profile stores a version interval; inspect the original ordered version vector for gaps and noncanonical order.",
                    0xfe0d => "Outer ECH does not establish GREASE versus real ECH, inner extensions or payload-length distribution; generated GREASE parameters are a hypothesis.",
                    _ => "Captured resumption/early-data content is connection-bound and cannot provide the corresponding secrets.",
                }.into(),
            });
        }
        if matches!(observed.extension_type, 5 | 45 | 0xff01) {
            requires_review.push(ProfileExtractionNote {
                field: format!("extensions.0x{:04x}", observed.extension_type),
                reason: "The editable profile uses the runtime encoder's default payload; compare the original bytes before reuse.".into(),
            });
        }
        if observed.extension_type == 34 {
            requires_review.push(ProfileExtractionNote {
                field: "delegated_credentials".into(),
                reason: "The extension can be emitted, but delegated certificate verification is not implemented.".into(),
            });
        }
    }
    TlsProfileExtraction {
        profile,
        observed: parsed.clone(),
        requires_review,
    }
}

/// Decode opaque IDs without sorting, deduplication or assumed identifier widths.
pub fn extract_trust_anchor_ids(data: &[u8]) -> Option<Vec<String>> {
    let length = u16::from_be_bytes(data.get(..2)?.try_into().ok()?) as usize;
    if length != data.len() - 2 {
        return None;
    }
    let mut offset = 2;
    let mut ids = Vec::new();
    while offset < data.len() {
        let length = *data.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            return None;
        }
        ids.push(hex::encode(data.get(offset..offset + length)?));
        offset += length;
    }
    Some(ids)
}
