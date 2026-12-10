# Extract or mirror a captured TLS ClientHello

`lkprofile` accepts one complete ClientHello handshake or complete plaintext TLS
records containing that handshake. Reassemble TCP first. A PCAP file is not an
input to these APIs.

## Create an editable profile

```rust
let extraction = lkprofile::extract_tls_profile("captured browser", &captured)?;
for note in &extraction.requires_review {
    println!("{}: {}", note.field, note.reason);
}
let mut profile = extraction.profile;
profile.name = "reviewed profile".into();
let json = serde_json::to_string_pretty(&profile)?;
```

The result separates an editable `profile`, original `observed` fields and
`requires_review` notes. A single capture does not determine extension shuffling,
padding distribution, ECH classification or session resumption policy. Review
these notes before using the saved profile. Trust Anchor IDs retain their
observed order and duplicate entries with `shuffle: false`.

Load the native profile with `lktls::profile::loader::from_json_str`, then pass it
to `Client::builder().fingerprint(profile)`. Other browser layers need their own
configuration. Editing a TLS profile does not reconstruct HTTP/2 or QUIC behavior.

C callers use `lk_tls_profile_extract_json` to query the required output size,
allocate that size plus one byte, then copy the JSON. Inspect and serialize the
`profile` member for `lk_client_builder_set_tls_profile_json`; passing the entire
extraction result is an error. See the [C ABI guide](../../lkrequest-ffi/README.md#editable-tls-profiles)
for ownership, error and buffer rules.

## Preserve an initial ClientHello exactly

```rust
let mirror = lkprofile::mirror_tls_client_hello(
    "upstream",
    &captured,
    "example.com",
    lkprofile::TlsMirrorOptions {
        scope: lkprofile::TlsMirrorScope::InitialRecords,
        ..Default::default()
    },
)?;
let profile = mirror.profile().clone();
// Configure the connector/client with this profile and compatible ALPN/ALPS.
// Observe bytes on the outgoing transport after establishing the connection.
let verification = mirror.verify_outbound(&outgoing_initial_records)?;
```

`ClientHello` scope preserves every handshake byte except the public key bytes
of real key shares. The TLS engine generates fresh key pairs and keeps the
corresponding private keys. `InitialRecords` also preserves record headers,
versions, lengths and fragmentation; it requires records as the input and as
verification evidence. It never falls back to handshake-only verification.

Supported key shares are X25519, P-256, P-384, P-521 and X25519MLKEM768. Captured
SNI and runtime ALPN/ALPS must remain compatible with the target connection.
If ECH is present, the caller must independently establish GREASE before setting
`confirmed_ech_grease`. Unknown extensions require an explicit static-use review.

PSK/resumption, early data, real ECH, HRR continuation, delegated credentials,
post-handshake client authentication and QUIC are rejected. Strict templates
cannot be loaded as ordinary preset bundles or through the editable C JSON
setter. The mirror API is currently Rust-only.

Preparation, outgoing-byte verification and a successful authenticated handshake
are separate checks. Mirroring retains normal certificate verification. Matching
JA3/JA4 alone does not prove byte equivalence. Neither mirror scope promises
identical later TLS messages, ciphertext, TCP packets, timing or HTTP traffic.

See [lkprofile](../../lkprofile/README.md#strict-upstream-mirror) for the full API
contract and diagnostic report fields.
