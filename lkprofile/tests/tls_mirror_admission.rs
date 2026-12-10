use lkprofile::{mirror_tls_client_hello, TlsMirrorOptions};
use lktls::{
    config::{CompileOptions, CompiledClientConfig, Transport},
    crypto::kx::{compute_shared_secret, generate_key_pair, KxGroup},
    handshake::{client_hello::ClientHelloBuilder, client_hello_wire::ClientHelloWire},
    profile::presets,
};

#[test]
fn all_five_key_share_groups_preserve_layout_and_keep_usable_private_keys() {
    for group in [
        KxGroup::X25519,
        KxGroup::Secp256r1,
        KxGroup::Secp384r1,
        KxGroup::Secp521r1,
        KxGroup::X25519MlKem768,
    ] {
        let mut profile = presets::chrome_131();
        profile.key_share_curves = vec![group.code_point()];
        if !profile.supported_groups.contains(&group.code_point()) {
            profile.supported_groups.push(group.code_point());
        }
        let captured = ClientHelloBuilder::new(&profile, "example.com")
            .build()
            .unwrap();
        let mirror = mirror_tls_client_hello(
            "group",
            &captured.message,
            "example.com",
            TlsMirrorOptions {
                confirmed_ech_grease: true,
                ..Default::default()
            },
        )
        .unwrap();
        let mut output = ClientHelloBuilder::new(mirror.profile(), "example.com")
            .build()
            .unwrap();
        let proof = mirror.verify_outbound(&output.message).unwrap();
        assert!(!proof.changed_offsets.is_empty(), "{group:?}");
        assert_eq!(proof.report.allowed_changes.len(), 1);
        let wire = ClientHelloWire::parse(&output.message).unwrap();
        let shares = wire.key_shares().unwrap();
        let share = shares
            .iter()
            .find(|share| share.group == group.code_point())
            .unwrap();
        let public = &wire.handshake[share.key_exchange.clone()];
        let key = output.key_shares.pop().unwrap();
        assert_eq!(public, key.public_key);
        if group != KxGroup::X25519MlKem768 {
            let peer = generate_key_pair(group).unwrap();
            let secret = compute_shared_secret(key, &peer.public_key).unwrap();
            assert_eq!(
                secret,
                compute_shared_secret(peer, public).unwrap(),
                "{group:?}"
            );
        }
    }
}

#[test]
fn tcp_mirror_is_rejected_when_compiled_for_quic() {
    let profile = presets::chrome_131();
    let captured = ClientHelloBuilder::new(&profile, "example.com")
        .build()
        .unwrap();
    let mirror = mirror_tls_client_hello(
        "tcp",
        &captured.message,
        "example.com",
        TlsMirrorOptions {
            confirmed_ech_grease: true,
            ..Default::default()
        },
    )
    .unwrap();
    let result = CompiledClientConfig::compile(
        mirror.into_profile(),
        Transport::Quic,
        CompileOptions::compatibility(),
    );
    let error = result.expect_err("TCP capture must never compile as a QUIC fingerprint");
    assert!(error.to_string().contains("QUIC"), "{error}");
}

#[test]
fn fresh_browser_capture_extracts_observations_and_keeps_manual_edits() {
    let bytes =
        hex::decode(include_str!("fixtures/chrome_158_localhost_initial_records.hex").trim())
            .unwrap();
    let extraction = lkprofile::extract_tls_profile("fresh Chrome 158", &bytes).unwrap();
    assert!(!extraction.requires_review.is_empty());
    assert!(extraction.profile.client_hello_mirror.is_none());
    assert_eq!(
        extraction.observed,
        lkprofile::parse_client_hello(&bytes).unwrap()
    );
    let mut profile = extraction.profile;
    profile.alpn_protocols = vec!["http/1.1".into()];
    profile.alps_protocols = None;
    profile
        .extensions
        .retain(|extension| !matches!(extension.extension_type, 0x4469 | 0x44cd));
    let reloaded = serde_json::from_str(&serde_json::to_string(&profile).unwrap()).unwrap();
    let encoded = ClientHelloBuilder::new(&reloaded, "localhost")
        .build()
        .unwrap();
    let observed = lkprofile::parse_client_hello(&encoded.message).unwrap();
    let alpn = observed
        .extensions
        .iter()
        .find(|ext| ext.extension_type == 16)
        .unwrap();
    assert_eq!(lkprofile::extract_alpn_protocols(&alpn.data), ["http/1.1"]);
}

#[test]
fn preparation_and_extraction_do_not_panic_on_single_byte_capture_mutations() {
    let source =
        hex::decode(include_str!("fixtures/chrome_158_localhost_initial_records.hex").trim())
            .unwrap();
    for offset in 0..source.len() {
        let mut mutated = source.clone();
        mutated[offset] ^= 0x80;
        let result = std::panic::catch_unwind(|| {
            let _ = lkprofile::extract_tls_profile("mutated", &mutated);
            let _ = mirror_tls_client_hello(
                "mutated",
                &mutated,
                "localhost",
                TlsMirrorOptions {
                    confirmed_ech_grease: true,
                    ..Default::default()
                },
            );
        });
        assert!(result.is_ok(), "capture byte {offset} caused a panic");
    }
}
