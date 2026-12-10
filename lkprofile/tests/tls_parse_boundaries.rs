use lkprofile::{is_grease_value, parse_client_hello};

fn hello() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x42; 32]);
    body.extend_from_slice(&[0, 0, 4, 0x13, 1, 0x13, 2, 1, 0]);
    body.extend_from_slice(&[0, 9, 0, 43, 0, 5, 4, 3, 4, 3, 3]);
    let mut out = vec![1, 0, 0, body.len() as u8];
    out.extend(body);
    out
}

fn record(payload: &[u8], version: u16) -> Vec<u8> {
    let mut out = vec![22];
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
fn rejects_inconsistent_handshake_and_record_lengths() {
    let bytes = hello();
    let mut zero_handshake_length = bytes.clone();
    zero_handshake_length[1..4].fill(0);
    assert!(parse_client_hello(&zero_handshake_length).is_err());
    let mut bad_record = record(&bytes, 0x0301);
    bad_record[3..5].copy_from_slice(&1u16.to_be_bytes());
    assert!(parse_client_hello(&bad_record).is_err());
}

#[test]
fn rejects_truncated_or_oversized_extensions() {
    let bytes = hello();
    assert!(parse_client_hello(&bytes[..bytes.len() - 1]).is_err());
    let mut oversized = bytes;
    let length_pos = oversized.len() - 7;
    oversized[length_pos..length_pos + 2].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(parse_client_hello(&oversized).is_err());
}

#[test]
fn reassembles_handshake_split_across_tls_records() {
    let bytes = hello();
    let mut records = record(&bytes[..40], 0x0301);
    records.extend(record(&bytes[40..], 0x0303));
    let parsed = parse_client_hello(&records).expect("reassemble complete records");
    assert_eq!(parsed.cipher_suites, vec![0x1301, 0x1302]);
    assert_eq!(parsed.extensions[0].data, vec![4, 3, 4, 3, 3]);
}

#[test]
fn grease_requires_equal_bytes() {
    for byte in (0x0au8..=0xfa).step_by(16) {
        assert!(is_grease_value(u16::from_be_bytes([byte, byte])));
    }
    assert!(!is_grease_value(0x1a2a));
    assert!(!is_grease_value(0x0afa));
}
