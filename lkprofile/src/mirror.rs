//! Strict initial ClientHello mirroring for a new upstream TCP TLS connection.

use crate::{extract::extract_tls_profile, ParseError};
use lktls::{
    handshake::{
        client_hello_wire::{is_grease, ClientHelloWire},
        mirror::StrictClientHello,
    },
    profile::types::{SessionResumptionConfig, TlsClientHelloStyle, TlsProfile},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMirrorScope {
    #[default]
    ClientHello,
    InitialRecords,
}

#[derive(Debug, Clone, Default)]
pub struct TlsMirrorOptions {
    pub scope: TlsMirrorScope,
    pub client_hello_style: TlsClientHelloStyle,
    pub confirmed_ech_grease: bool,
    pub confirmed_static_extensions: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedTlsChange {
    pub field: String,
    /// Offset in the reassembled handshake, including its four-byte header.
    pub offset: usize,
    pub length: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsMirrorReport {
    pub requested_scope: TlsMirrorScope,
    pub source_has_records: bool,
    pub allowed_changes: Vec<AllowedTlsChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsMirrorVerification {
    pub report: TlsMirrorReport,
    pub verified_scope: TlsMirrorScope,
    /// Actual changed bytes, all confined to the allowed key-exchange regions.
    pub changed_offsets: Vec<usize>,
}

#[derive(Debug, thiserror::Error)]
pub enum TlsMirrorError {
    #[error("invalid capture: {0}")]
    Input(#[from] ParseError),
    #[error("{0}")]
    Constraint(#[from] lktls::error::TlsError),
}

/// Prepared mirror. Preparation, wire verification and handshake completion
/// are deliberately separate results.
#[derive(Debug, Clone)]
pub struct TlsMirror {
    profile: TlsProfile,
    report: TlsMirrorReport,
}

/// Prepare a fresh upstream handshake. Unsupported dynamic state is rejected.
pub fn mirror_tls_client_hello(
    name: &str,
    bytes: &[u8],
    hostname: &str,
    options: TlsMirrorOptions,
) -> Result<TlsMirror, TlsMirrorError> {
    let mut profile = extract_tls_profile(name, bytes)?.profile;
    profile.session_resumption = SessionResumptionConfig::disabled();
    profile.randomization = None;
    profile.tls_client_hello_style = options.client_hello_style;
    let template = StrictClientHello {
        input: hex::encode(bytes),
        mirror_initial_records: options.scope == TlsMirrorScope::InitialRecords,
        confirmed_ech_grease: options.confirmed_ech_grease,
        confirmed_static_extensions: options.confirmed_static_extensions,
    };
    let wire = template.validate(&profile, hostname)?;
    let allowed_changes = wire
        .key_shares()?
        .iter()
        .enumerate()
        .filter(|(_, share)| !is_grease(share.group))
        .map(|(index, share)| AllowedTlsChange {
            field: format!("key_share.entries[{index}].key_exchange"),
            offset: share.key_exchange.start,
            length: share.key_exchange.len(),
            reason: "Generate an upstream key pair and retain its private key for the handshake."
                .into(),
        })
        .collect();
    let report = TlsMirrorReport {
        requested_scope: options.scope,
        source_has_records: wire.records.is_some(),
        allowed_changes,
    };
    profile.client_hello_mirror = Some(template);
    Ok(TlsMirror { profile, report })
}

impl TlsMirror {
    pub fn profile(&self) -> &TlsProfile {
        &self.profile
    }
    pub fn into_profile(self) -> TlsProfile {
        self.profile
    }
    pub fn report(&self) -> &TlsMirrorReport {
        &self.report
    }

    /// Verify actual outbound bytes. Record-level requests require record-level evidence.
    pub fn verify_outbound(&self, bytes: &[u8]) -> Result<TlsMirrorVerification, TlsMirrorError> {
        let template = self
            .profile
            .client_hello_mirror
            .as_ref()
            .expect("prepared mirror template");
        let source = template.wire()?;
        let actual = ClientHelloWire::parse(bytes)?;
        template.verify_handshake(&actual.handshake)?;
        if template.mirror_initial_records && source.records != actual.records {
            return Err(lktls::error::TlsError::InvalidProfile(
                "strict mirror records: headers or fragmentation differ, or boundaries unavailable"
                    .into(),
            )
            .into());
        }
        let changed_offsets = source
            .handshake
            .iter()
            .zip(&actual.handshake)
            .enumerate()
            .filter_map(|(offset, (a, b))| (a != b).then_some(offset))
            .collect();
        Ok(TlsMirrorVerification {
            report: self.report.clone(),
            verified_scope: self.report.requested_scope,
            changed_offsets,
        })
    }
}
