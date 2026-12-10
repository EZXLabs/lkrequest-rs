# lkprofile

`lkprofile` parses captured TLS ClientHello and HTTP/2 frame data into structured fingerprint profiles.

It is an internal workspace library used by capture, conversion, and regression tooling. The crate is not published independently.

## Capabilities

- parse TLS ClientHello fields and extension order;
- derive `lktls::TlsProfile` data;
- parse HTTP/2 frame sequences and fingerprint-relevant settings;
- normalize and hash captured structures for comparison;
- serialize profile data for tooling and fixtures.

Parsing a capture does not by itself establish browser fidelity. Stable fields, randomized values, platform differences, Finch experiments, and request-context behavior must be evaluated separately.

## Editable Extraction

`extract_tls_profile(name, bytes)` returns `TlsProfileExtraction`:

- `profile`: an editable `lktls::TlsProfile` for reuse and manual adjustment;
- `observed`: parsed fields and ordered extension payloads from this observation;
- `requires_review`: inferred policies and capabilities that need review.

One sample cannot establish extension shuffling, session policies, ECH GREASE
versus real ECH, ECH inner contents, or a padding/payload-length distribution.
ECH defaults in the editable profile are hypotheses. Trust Anchor IDs are decoded
without sorting or deduplication and start with `shuffle: false`.

The legacy `parse_client_hello` / `build_tls_profile` functions remain available
for compatibility; they provide no strict reconstruction guarantee. Matching JA3,
JA3N, or JA4 does not establish byte equivalence. No `schema_version` is added.

## Strict Upstream Mirror

`mirror_tls_client_hello(name, bytes, hostname, options)` prepares a `TlsMirror`.
Input must contain exactly one complete ClientHello, as a bare handshake or
reassembled from complete plaintext TLS records. Truncation, trailing messages,
inconsistent vector lengths and duplicate extensions are errors.

```rust
use lkprofile::{mirror_tls_client_hello, TlsMirrorOptions};
use lktls::handshake::client_hello::ClientHelloBuilder;

fn example(captured: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
let mirror = mirror_tls_client_hello(
    "upstream", captured, "example.com", TlsMirrorOptions::default(),
)?;
// The same profile is accepted by lkrequest::TlsConnector::new(...).
let output = ClientHelloBuilder::new(mirror.profile(), "example.com").build()?;
let verification = mirror.verify_outbound(&output.message)?;
assert_eq!(verification.report.allowed_changes, mirror.report().allowed_changes);
Ok(())
}
```

For a live connection, pass `mirror.profile().clone()` or `mirror.into_profile()`
to `lkrequest::TlsConnector::new`. The TLS engine generates and retains fresh
private keys. If the capture advertises ALPS, explicitly configure the connector's
`alps_payload` (including an empty payload when appropriate). Configure certificate
trust normally. Changes to the target SNI or ALPN/ALPS configuration fail instead
of silently rewriting the capture.

### Exact Guarantee

| Scope | Guaranteed on successful verification |
| --- | --- |
| `ClientHello` (default) | Every handshake byte except actual non-GREASE `key_share.key_exchange` bytes is identical. |
| `InitialRecords` | The same guarantee plus exact initial record types, versions, count, lengths and fragmentation. Requires complete captured records; bare input is rejected. |
| Allowed changes | Fresh key-exchange public bytes only; groups, order and lengths remain identical. Offsets are declared in `report().allowed_changes` before encoding. |
| Always retained | ClientRandom, session ID, cipher lists, extension order and payloads, GREASE values/dummy shares, padding, SNI, ALPN/ALPS and Trust Anchor IDs including duplicate IDs and order. |

`InitialRecords` preserves TLS record boundaries, not TCP segmentation. Calling
`ClientHelloBuilder` directly returns a bare handshake; use the TLS driver or
connector to emit the requested records. `verify_outbound` requires record bytes
when `InitialRecords` was requested and never reduces the requested scope.

### Current Restrictions

- TCP TLS 1.2/1.3 initial handshakes only, with null compression. Supported real
  key shares: X25519, P-256, P-384, P-521 and X25519MLKEM768 with their standard lengths.
- PSK/resumption offers, nonempty TLS 1.2 tickets, early data, captured HRR cookies,
  delegated credentials, post-handshake client authentication and QUIC transport
  parameters are rejected. TLS 1.2 session IDs are retained for a full handshake;
  they do not supply cached session secrets.
- A server HelloRetryRequest fails explicitly; mirroring a second ClientHello
  is not implemented. There is no automatic retry with a different fingerprint.
- Real/unknown ECH is rejected by default. Set `confirmed_ech_grease: true` only
  with independent evidence that the capture is GREASE. Outer bytes alone cannot
  establish this. A confirmation does not add real ECH support.
- Unknown extensions fail unless their IDs appear in
  `confirmed_static_extensions`. This confirms static reuse, not implementation
  of a new negotiated TLS feature. Known unsupported state cannot be bypassed
  using this list. New Chrome extensions therefore survive verbatim only after
  explicit capability review.
- Random/session ID overrides and runtime ECH, QUIC or resumption state that would
  rewrite the template fail. Reusing a prepared template still generates new keys.

### Evidence And Limits

Preparation (`report`) establishes constraints, not a completed connection.
`verify_outbound(bytes)` checks the supplied output bytes and returns actual
changed offsets. To establish wire fidelity, supply bytes observed on the outgoing
transport; builder output alone establishes encoding fidelity. This verification
does not prove private-key ownership or handshake success. A successful connector
handshake establishes those separately, subject to the server's negotiated choice.

Neither scope promises identical server responses, certificates, later handshake
messages, CCS/Finished, encrypted records, timing, TCP packets, HTTP/2 or QUIC/H3.
Two MITM TLS connections have different secrets and transcripts. The API does not
claim full-session TLS traffic reconstruction. Certificate verification remains a
separate connector policy; strict mirroring does not disable it.

## Validation

```bash
cargo test -p lkprofile
cargo doc -p lkprofile --no-deps
```

## License

Licensed under the Apache License 2.0.
