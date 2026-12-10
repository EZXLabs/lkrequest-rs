//! Strict initial ClientHello templates. Only real key-exchange bytes may change.

use super::client_hello_wire::{is_grease, ClientHelloWire, Cursor, WireKeyShare};
use crate::{
    crypto::kx::KxGroup,
    error::{Result, TlsError},
    profile::types::TlsProfile,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[cfg(test)]
thread_local! {
    static CAPTURE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn reject(field: &str, reason: &str) -> TlsError {
    TlsError::InvalidProfile(format!("strict mirror {field}: {reason}"))
}

/// Per-connection capture, not a reusable browser fingerprint preset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrictClientHello {
    /// Hex-encoded bare handshake or complete initial TLS records.
    pub input: String,
    /// Require original TLS record headers and fragmentation as well as the handshake.
    #[serde(default)]
    pub mirror_initial_records: bool,
    /// Caller has independently established that extension 0xfe0d is GREASE.
    #[serde(default)]
    pub confirmed_ech_grease: bool,
    /// Unknown extension IDs explicitly confirmed to be connection-independent.
    #[serde(default)]
    pub confirmed_static_extensions: Vec<u16>,
}

/// Validated capture and immutable layout shared by all uses of a compiled config.
#[derive(Debug)]
pub(crate) struct CompiledMirror {
    wire: ClientHelloWire,
    shares: Box<[WireKeyShare]>,
    server_name: Option<Box<[u8]>>,
}

impl CompiledMirror {
    pub(crate) fn wire(&self) -> &ClientHelloWire {
        &self.wire
    }

    pub(crate) fn key_shares(&self) -> &[WireKeyShare] {
        &self.shares
    }

    pub(crate) fn validate_hostname(&self, hostname: &str) -> Result<()> {
        if hostname.is_empty() {
            return Err(reject("server_name", "target hostname is empty"));
        }
        if let Some(captured) = &self.server_name {
            if captured.as_ref() != hostname.as_bytes() {
                return Err(reject(
                    "server_name",
                    "target hostname differs from capture",
                ));
            }
        } else if !super::hostname_is_ip_literal(hostname) {
            return Err(reject(
                "server_name",
                "capture has no SNI for the requested DNS hostname",
            ));
        }
        Ok(())
    }

    pub(crate) fn verify_handshake(&self, outbound: &[u8]) -> Result<()> {
        verify_handshake(&self.wire, &self.shares, outbound)
    }
}

impl StrictClientHello {
    pub fn wire(&self) -> Result<ClientHelloWire> {
        #[cfg(test)]
        CAPTURE_READS.with(|reads| reads.set(reads.get() + 1));
        let input = super::client_hello::decode_hex(&self.input)?;
        #[cfg(test)]
        super::config_measurement::capture_parse(input.len());
        let wire = ClientHelloWire::parse(&input)?;
        #[cfg(test)]
        super::config_measurement::copied(
            super::config_measurement::CopySite::MirrorCaptureInput,
            wire.handshake.len(),
        );
        if self.mirror_initial_records && wire.records.is_none() {
            return Err(reject("records", "record boundaries unavailable"));
        }
        Ok(wire)
    }

    /// Reject unsupported connection state and misleading capability declarations.
    pub fn validate(&self, profile: &TlsProfile, hostname: &str) -> Result<ClientHelloWire> {
        if hostname.is_empty() {
            return Err(reject("server_name", "target hostname is empty"));
        }
        let compiled = self.compile(profile)?;
        compiled.validate_hostname(hostname)?;
        Ok(compiled.wire)
    }

    pub(crate) fn compile(&self, profile: &TlsProfile) -> Result<CompiledMirror> {
        let wire = self.wire()?;
        let mut server_name = None;
        if wire.protocol_version != 0x0303 || wire.compression_methods != [0] {
            return Err(reject(
                "header",
                "only TLS 1.2/1.3 with null compression is supported",
            ));
        }
        if wire.records.as_ref().is_some_and(|records| {
            records
                .iter()
                .any(|r| !(0x0301..=0x0303).contains(&r.version) || r.length == 0)
        }) {
            return Err(reject(
                "records",
                "unsupported record version or empty fragment",
            ));
        }
        if profile.session_resumption.any_enabled()
            || profile
                .randomization
                .as_ref()
                .is_some_and(|v| v.shuffle_extensions)
        {
            return Err(reject(
                "configuration",
                "resumption and extension randomization must be disabled",
            ));
        }
        let mut seen = HashSet::new();
        for extension in &wire.extensions {
            let kind = extension.extension_type;
            let data = &wire.handshake[extension.payload.clone()];
            if !seen.insert(kind) {
                return Err(reject(
                    "extensions",
                    &format!("duplicate extension 0x{kind:04x}"),
                ));
            }
            if is_grease(kind) {
                continue;
            }
            let mut cursor = Cursor::new(data);
            match kind {
                0 => {
                    let names = cursor.vector16()?;
                    cursor.finished()?;
                    let mut name = Cursor::new(names);
                    if name.byte()? != 0 {
                        return Err(reject("server_name", "unsupported name type"));
                    }
                    let captured = name.vector16()?;
                    name.finished()?;
                    server_name = Some(Box::from(captured));
                }
                16 | 0x4469 | 0x44cd => {
                    let protocols = cursor.vector16()?;
                    cursor.finished()?;
                    if protocols.is_empty() {
                        return Err(reject("ALPN/ALPS", "empty protocol list"));
                    }
                    let mut items = Cursor::new(protocols);
                    let mut names = Vec::new();
                    while items.pos < protocols.len() {
                        let item = items.vector8()?;
                        if item.is_empty() {
                            return Err(reject("ALPN/ALPS", "empty protocol"));
                        }
                        names.push(
                            std::str::from_utf8(item)
                                .map_err(|_| reject("ALPN/ALPS", "non-UTF8 protocol"))?
                                .to_owned(),
                        );
                    }
                    let configured = if kind == 16 {
                        Some(&profile.alpn_protocols)
                    } else {
                        profile.alps_protocols.as_ref()
                    };
                    if configured != Some(&names) {
                        return Err(reject("ALPN/ALPS", "runtime protocols differ from capture"));
                    }
                }
                27 => {
                    let algorithms = cursor.vector8()?;
                    cursor.finished()?;
                    if algorithms.is_empty()
                        || algorithms.len() % 2 != 0
                        || algorithms
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .any(|v| !matches!(u16::from_be_bytes([v[0], v[1]]), 1..=3))
                    {
                        return Err(reject(
                            "compress_certificate",
                            "unsupported compression algorithm",
                        ));
                    }
                }
                34 => {
                    return Err(reject(
                        "delegated_credentials",
                        "delegated certificate verification is not implemented",
                    ))
                }
                49 => {
                    return Err(reject(
                        "post_handshake_auth",
                        "post-handshake client authentication is not implemented",
                    ))
                }
                35 if !data.is_empty() => {
                    return Err(reject(
                        "session_ticket",
                        "captured TLS 1.2 resumption state is unavailable",
                    ))
                }
                41 | 42 | 44 => {
                    return Err(reject(
                        "session_state",
                        "PSK, early_data and captured HRR cookies are unsupported",
                    ))
                }
                57 => {
                    return Err(reject(
                        "QUIC",
                        "TCP mirror does not support QUIC transport parameters",
                    ))
                }
                0xfe0d if !self.confirmed_ech_grease => {
                    return Err(reject(
                        "ECH",
                        "real/unknown ECH requires inner context; confirm GREASE explicitly",
                    ))
                }
                0xfe0d => {
                    if cursor.byte()? != 0 {
                        return Err(reject("ECH", "expected outer GREASE"));
                    }
                    cursor.take(5)?;
                    cursor.vector16()?;
                    if cursor.vector16()?.is_empty() {
                        return Err(reject("ECH", "empty payload"));
                    }
                    cursor.finished()?;
                }
                0xca34 => {
                    let ids = cursor.vector16()?;
                    cursor.finished()?;
                    let mut items = Cursor::new(ids);
                    while items.pos < ids.len() {
                        if items.vector8()?.is_empty() {
                            return Err(reject("trust_anchor_ids", "empty ID"));
                        }
                    }
                }
                10 | 13 | 50 => {
                    let values = cursor.vector16()?;
                    cursor.finished()?;
                    if values.is_empty() || values.len() % 2 != 0 {
                        return Err(reject("extensions", "invalid u16 vector"));
                    }
                }
                11 => {
                    if cursor.vector8()? != [0] {
                        return Err(reject(
                            "ec_point_formats",
                            "only uncompressed points are supported",
                        ));
                    }
                    cursor.finished()?;
                }
                43 => {
                    let values = cursor.vector8()?;
                    cursor.finished()?;
                    if values.is_empty()
                        || values.len() % 2 != 0
                        || values.as_chunks::<2>().0.iter().any(|v| {
                            let version = u16::from_be_bytes([v[0], v[1]]);
                            !is_grease(version) && !matches!(version, 0x0303 | 0x0304)
                        })
                    {
                        return Err(reject(
                            "supported_versions",
                            "only TLS 1.2/1.3 and GREASE are supported",
                        ));
                    }
                }
                45 => {
                    let modes = cursor.vector8()?;
                    cursor.finished()?;
                    if modes.is_empty() || modes.iter().any(|v| *v > 1) {
                        return Err(reject("psk_key_exchange_modes", "invalid modes"));
                    }
                }
                18 | 22 | 23 => cursor.finished()?,
                21 if data.iter().any(|v| *v != 0) => {
                    return Err(reject("padding", "padding bytes must be zero"))
                }
                28 => {
                    let limit = cursor.word()?;
                    cursor.finished()?;
                    if !(64..=16385).contains(&limit) {
                        return Err(reject("record_size_limit", "out of range"));
                    }
                }
                0xff01 => {
                    if !cursor.vector8()?.is_empty() {
                        return Err(reject(
                            "renegotiation_info",
                            "renegotiation state is unsupported",
                        ));
                    }
                    cursor.finished()?;
                }
                5 => {
                    if cursor.byte()? != 1 {
                        return Err(reject("status_request", "only OCSP is supported"));
                    }
                    let responders = cursor.vector16()?;
                    let mut ids = Cursor::new(responders);
                    while ids.pos < responders.len() {
                        ids.vector16()?;
                    }
                    cursor.vector16()?;
                    cursor.finished()?;
                }
                47 => {
                    let names = cursor.vector16()?;
                    let mut items = Cursor::new(names);
                    while items.pos < names.len() {
                        items.vector16()?;
                    }
                    cursor.finished()?;
                }
                21 | 35 | 51 => {}
                _ if self.confirmed_static_extensions.contains(&kind) => {}
                _ => {
                    return Err(reject(
                        "extensions",
                        &format!("unconfirmed extension 0x{kind:04x}"),
                    ))
                }
            }
        }
        let shares = wire.key_shares()?;
        if shares.iter().any(|share| share.key_exchange.is_empty()) {
            return Err(reject("key_share", "empty key exchange payload"));
        }
        let mut groups = HashSet::new();
        for share in shares.iter().filter(|s| !is_grease(s.group)) {
            let group = KxGroup::from_code_point(share.group);
            if group.is_none() || !groups.insert(share.group) {
                return Err(reject(
                    "key_share",
                    &format!("unsupported or duplicate group 0x{:04x}", share.group),
                ));
            }
            let length = match group.expect("supported group") {
                KxGroup::X25519 => 32,
                KxGroup::Secp256r1 => 65,
                KxGroup::Secp384r1 => 97,
                KxGroup::Secp521r1 => 133,
                KxGroup::X25519MlKem768 => 1216,
            };
            if share.key_exchange.len() != length {
                return Err(reject(
                    "key_share",
                    "public key length does not match group",
                ));
            }
        }
        let actual: Vec<_> = shares
            .iter()
            .filter(|s| !is_grease(s.group))
            .map(|s| s.group)
            .collect();
        if actual != profile.key_share_curves {
            return Err(reject("key_share", "runtime groups differ from capture"));
        }
        Ok(CompiledMirror {
            wire,
            shares: shares.into(),
            server_name,
        })
    }

    /// Compare every byte outside actual, non-GREASE key-share payloads.
    pub fn verify_handshake(&self, outbound: &[u8]) -> Result<()> {
        let wire = self.wire()?;
        let shares = wire.key_shares()?;
        verify_handshake(&wire, &shares, outbound)
    }
}

fn verify_handshake(
    wire: &ClientHelloWire,
    shares: &[WireKeyShare],
    outbound: &[u8],
) -> Result<()> {
    ClientHelloWire::parse(outbound)?;
    #[cfg(test)]
    super::config_measurement::copied(
        super::config_measurement::CopySite::MirrorValidationInput,
        outbound.len(),
    );
    if outbound.len() != wire.handshake.len() {
        return Err(reject("handshake.length", "output length changed"));
    }
    for (offset, (expected, actual)) in wire.handshake.iter().zip(outbound).enumerate() {
        if expected != actual
            && !shares
                .iter()
                .any(|s| !is_grease(s.group) && s.key_exchange.contains(&offset))
        {
            return Err(reject(
                &format!("handshake[{offset}]"),
                "static byte changed",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        ClientConfigTemplate, CompileOptions, CompiledClientConfig, ConnectionInputs, Transport,
    };
    use crate::handshake::{client_hello::ClientHelloBuilder, driver::HandshakeDriver};
    use std::sync::Arc;

    fn profile() -> TlsProfile {
        let mut profile = crate::profile::presets::chrome_155();
        profile.randomization = None;
        profile.session_resumption.tls13_psk = false;
        profile.session_resumption.tls12_session_ticket = false;
        let message = ClientHelloBuilder::new(&profile, "localhost")
            .build()
            .unwrap()
            .message;
        let mut records = Vec::new();
        for (version, bytes) in [(0x0301u16, &message[..40]), (0x0303, &message[40..])] {
            records.push(22);
            records.extend_from_slice(&version.to_be_bytes());
            records.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            records.extend_from_slice(bytes);
        }
        profile.client_hello_mirror = Some(StrictClientHello {
            input: crate::crypto::to_hex(&records),
            mirror_initial_records: true,
            confirmed_ech_grease: true,
            confirmed_static_extensions: Vec::new(),
        });
        profile
    }

    #[test]
    fn compiled_mirror_parses_capture_once_across_connections_and_framing() {
        let profile = profile();
        CAPTURE_READS.with(|reads| reads.set(0));
        let compiled =
            CompiledClientConfig::compile(profile, Transport::Tcp, CompileOptions::compatibility())
                .unwrap();
        let mirror = compiled.mirror.as_ref().unwrap();
        assert_eq!(CAPTURE_READS.with(std::cell::Cell::get), 1);
        let template = ClientConfigTemplate::from_compiled(compiled.clone());
        let shared = template.clone().compile().unwrap();
        assert!(Arc::ptr_eq(mirror, shared.mirror.as_ref().unwrap()));
        let mut previous = None;
        for _ in 0..2 {
            let mut inputs = ConnectionInputs::new("localhost", 443);
            inputs.alps_payload = Some(Vec::new());
            compiled.validate_connection(&inputs).unwrap();
            let mut driver = HandshakeDriver::from_compiled(compiled.clone(), inputs).unwrap();
            let records = driver.start().unwrap();
            let wire = ClientHelloWire::parse(&records).unwrap();
            assert_eq!(wire.records, mirror.wire().records);
            mirror.verify_handshake(&wire.handshake).unwrap();
            if let Some(previous) = previous {
                assert_ne!(previous, wire.handshake);
            }
            previous = Some(wire.handshake);
        }
        assert_eq!(CAPTURE_READS.with(std::cell::Cell::get), 1);
        assert!(mirror.validate_hostname("another.example").is_err());
        assert!(mirror.validate_hostname("").is_err());
    }

    #[test]
    fn cached_mirror_keeps_final_byte_verification_and_legacy_validation() {
        let profile = profile();
        let legacy = profile.client_hello_mirror.as_ref().unwrap();
        let validated = legacy.validate(&profile, "localhost").unwrap();
        let compiled = CompiledClientConfig::compile(
            profile.clone(),
            Transport::Tcp,
            CompileOptions::compatibility(),
        )
        .unwrap();
        let mirror = compiled.mirror.as_ref().unwrap();
        assert_eq!(mirror.wire().handshake, validated.handshake);
        let output = ClientHelloBuilder::new(&compiled.hello_profile, "localhost")
            .with_compiled(Some(&compiled))
            .build()
            .unwrap()
            .message;
        legacy.verify_handshake(&output).unwrap();
        mirror.verify_handshake(&output).unwrap();
        let mut changed = output.clone();
        changed[6] ^= 1;
        assert!(mirror.verify_handshake(&changed).is_err());
        let share = mirror
            .key_shares()
            .iter()
            .find(|share| !is_grease(share.group))
            .unwrap();
        let mut changed = output;
        changed[share.key_exchange.start] ^= 1;
        mirror.verify_handshake(&changed).unwrap();
        let mut invalid = profile;
        invalid.session_resumption.tls13_psk = true;
        assert!(CompiledClientConfig::compile(
            invalid,
            Transport::Tcp,
            CompileOptions::compatibility()
        )
        .is_err());
    }
}
