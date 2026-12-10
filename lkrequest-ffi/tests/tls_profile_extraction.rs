use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use lkrequest::lktls::handshake::client_hello::ClientHelloBuilder;
use lkrequest_ffi::*;
use serde_json::{json, Value};

fn chrome_capture() -> Vec<u8> {
    include_str!("../../lkprofile/tests/fixtures/chrome_156_peet_clienthello.hex")
        .trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn extract(bytes: &[u8]) -> Value {
    let mut len = 0;
    let mut error = ptr::null_mut();
    assert_eq!(
        lk_tls_profile_extract_json(
            c"editable".as_ptr(),
            8,
            bytes.as_ptr(),
            bytes.len(),
            ptr::null_mut(),
            0,
            &mut len,
            &mut error,
        ),
        lk_status_t::LK_OK
    );
    assert!(error.is_null());
    let mut output = vec![0xffu8; len + 1];
    assert_eq!(
        lk_tls_profile_extract_json(
            c"editable".as_ptr(),
            8,
            bytes.as_ptr(),
            bytes.len(),
            output.as_mut_ptr().cast(),
            output.len(),
            &mut len,
            &mut error,
        ),
        lk_status_t::LK_OK
    );
    assert!(error.is_null());
    assert_eq!(output[len], 0);
    serde_json::from_slice(&output[..len]).unwrap()
}

fn client_info(builder: *mut lk_client_builder_t) -> Value {
    let mut client = ptr::null_mut();
    let mut error = ptr::null_mut();
    assert_eq!(
        lk_client_builder_build(builder, &mut client, &mut error),
        lk_status_t::LK_OK
    );
    assert!(error.is_null());
    let mut output = ptr::null();
    let mut len = 0;
    assert_eq!(
        lk_client_fingerprint_info_json(client, &mut output, &mut len, &mut error),
        lk_status_t::LK_OK
    );
    let value =
        serde_json::from_slice(unsafe { std::slice::from_raw_parts(output.cast::<u8>(), len) })
            .unwrap();
    lk_client_free(client);
    value
}

#[test]
fn extracts_observations_review_notes_and_trust_anchor_ids_from_handshake_and_records() {
    let hello = chrome_capture();
    let extracted = extract(&hello);
    assert_eq!(extracted["profile"]["name"], "editable");
    assert!(extracted.get("schema_version").is_none());
    assert!(extracted["profile"]["client_hello_mirror"].is_null());
    assert!(!extracted["requires_review"].as_array().unwrap().is_empty());
    let observed = extracted["observed"]["extensions"].as_array().unwrap();
    let source = observed
        .iter()
        .find(|ext| ext["extension_type"] == 0xca34)
        .unwrap();
    let payload: Vec<u8> = serde_json::from_value(source["data"].clone()).unwrap();
    let ids = lkprofile::extract_trust_anchor_ids(&payload).unwrap();
    let extensions = extracted["profile"]["extensions"].as_array().unwrap();
    let anchors = extensions
        .iter()
        .find(|ext| ext["extension_type"] == 0xca34)
        .unwrap();
    assert_eq!(anchors["source"]["ids"], json!(ids));
    assert_eq!(anchors["source"]["shuffle"], false);
    assert!(extracted["requires_review"]
        .as_array()
        .unwrap()
        .iter()
        .any(|note| note["field"] == "trust_anchor_ids.shuffle"));

    let mut records = Vec::new();
    for fragment in [&hello[..40], &hello[40..]] {
        records.extend_from_slice(&[22, 3, 1]);
        records.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        records.extend_from_slice(fragment);
    }
    assert_eq!(extract(&records), extracted);
}

#[test]
fn extraction_checks_buffers_lengths_and_malformed_inputs() {
    let hello = chrome_capture();
    let mut len = 0;
    assert_eq!(
        lk_tls_profile_extract_json(
            ptr::null(),
            0,
            hello.as_ptr(),
            hello.len(),
            ptr::null_mut(),
            0,
            &mut len,
            ptr::null_mut(),
        ),
        lk_status_t::LK_OK
    );
    let mut short = vec![b'X'; len];
    let mut error = ptr::null_mut();
    assert_eq!(
        lk_tls_profile_extract_json(
            ptr::null(),
            0,
            hello.as_ptr(),
            hello.len(),
            short.as_mut_ptr().cast(),
            short.len(),
            &mut len,
            &mut error,
        ),
        lk_status_t::LK_ERR
    );
    assert_eq!(len, short.len());
    assert_eq!(short[0], 0);
    assert!(short[1..].iter().all(|byte| *byte == b'X'));
    assert_eq!(
        lk_error_code(error),
        lk_error_code_t::LK_ERR_RESOURCE_LIMIT_EXCEEDED
    );
    lk_error_free(error);

    for (data, size) in [
        (ptr::null(), 1),
        (ptr::null(), 0),
        (hello.as_ptr(), hello.len() - 1),
    ] {
        len = usize::MAX;
        assert_eq!(
            lk_tls_profile_extract_json(
                ptr::null(),
                0,
                data,
                size,
                ptr::null_mut(),
                0,
                &mut len,
                &mut error,
            ),
            lk_status_t::LK_ERR
        );
        assert_eq!(len, 0);
        assert_eq!(
            lk_error_code(error),
            lk_error_code_t::LK_ERR_INVALID_ARGUMENT
        );
        lk_error_free(error);
    }
    assert_eq!(
        lk_tls_profile_extract_json(
            ptr::null(),
            0,
            hello.as_ptr(),
            hello.len(),
            ptr::null_mut(),
            1,
            &mut len,
            ptr::null_mut(),
        ),
        lk_status_t::LK_ERR
    );
    assert_eq!(
        lk_tls_profile_extract_json(
            ptr::null(),
            0,
            hello.as_ptr(),
            hello.len(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        ),
        lk_status_t::LK_ERR
    );
    assert_eq!(
        lk_tls_profile_extract_json(
            [0xffu8].as_ptr().cast(),
            1,
            hello.as_ptr(),
            hello.len(),
            ptr::null_mut(),
            0,
            &mut len,
            ptr::null_mut(),
        ),
        lk_status_t::LK_ERR
    );
}

#[test]
fn editable_profile_override_is_copied_preserves_other_layers_and_can_be_cleared() {
    let builder = lk_client_builder_new();
    let mut profile = extract(&chrome_capture())["profile"].clone();
    profile["name"] = json!("manually edited");
    let serialized = profile.to_string();
    assert_eq!(
        lk_client_builder_set_tls_profile_json(
            builder,
            serialized.as_ptr().cast(),
            serialized.len()
        ),
        lk_status_t::LK_OK
    );
    drop(serialized);
    assert_eq!(
        lk_client_builder_set_preset(builder, c"firefox_147".as_ptr()),
        lk_status_t::LK_OK
    );
    for invalid in ["", "{}", "{", "{\"name\":\"incomplete\"}"] {
        assert_eq!(
            lk_client_builder_set_tls_profile_json(builder, invalid.as_ptr().cast(), invalid.len()),
            lk_status_t::LK_ERR
        );
    }
    let info = client_info(builder);
    assert_eq!(info["tls"], profile);
    assert_eq!(
        info["h2"],
        serde_json::to_value(lkrequest::preset::firefox_147().h2_profile).unwrap()
    );
    assert_eq!(
        lk_client_builder_set_tls_profile_json(builder, ptr::null(), 0),
        lk_status_t::LK_OK
    );
    assert_eq!(client_info(builder)["tls"]["name"], "Firefox 147");
    lk_client_builder_free(builder);
}

#[test]
fn editable_profile_rejects_invalid_structure_without_replacing_override() {
    let builder = lk_client_builder_new();
    let valid = serde_json::to_value(lkrequest::lktls::profile::presets::chrome_155()).unwrap();
    let serialized = valid.to_string();
    assert_eq!(
        lk_client_builder_set_tls_profile_json(
            builder,
            serialized.as_ptr().cast(),
            serialized.len()
        ),
        lk_status_t::LK_OK
    );
    let mut invalid = valid.clone();
    invalid["cipher_suites"] = json!([]);
    let serialized = invalid.to_string();
    assert_eq!(
        lk_client_builder_set_tls_profile_json(
            builder,
            serialized.as_ptr().cast(),
            serialized.len()
        ),
        lk_status_t::LK_ERR,
        "a TLS profile with no cipher suites must be rejected at the setter"
    );
    assert_eq!(client_info(builder)["tls"], valid);
    for (field, value) in [
        ("session_id_length", json!(33)),
        ("supported_groups", json!([])),
        ("key_share_curves", json!([0xffff])),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        let serialized = invalid.to_string();
        assert_eq!(
            lk_client_builder_set_tls_profile_json(
                builder,
                serialized.as_ptr().cast(),
                serialized.len()
            ),
            lk_status_t::LK_ERR
        );
    }
    for data in ["x0".to_string(), "0".into(), "00".repeat(65_536)] {
        let mut invalid = valid.clone();
        invalid["extensions"][0]["source"] = json!({"type": "raw_bytes", "data": data});
        let serialized = invalid.to_string();
        assert_eq!(
            lk_client_builder_set_tls_profile_json(
                builder,
                serialized.as_ptr().cast(),
                serialized.len()
            ),
            lk_status_t::LK_ERR
        );
    }
    assert_eq!(client_info(builder)["tls"], valid);
    lk_client_builder_free(builder);
}

#[test]
fn editable_profile_api_rejects_mirror_templates_and_invalid_arguments() {
    let builder = lk_client_builder_new();
    let mut profile = extract(&chrome_capture())["profile"].clone();
    profile["client_hello_mirror"] = json!({"input": "00"});
    let serialized = profile.to_string();
    assert_eq!(
        lk_client_builder_set_tls_profile_json(
            builder,
            serialized.as_ptr().cast(),
            serialized.len()
        ),
        lk_status_t::LK_ERR
    );
    assert_eq!(
        lk_client_builder_set_tls_profile_json(builder, ptr::null(), 1),
        lk_status_t::LK_ERR
    );
    assert_eq!(
        lk_client_builder_set_tls_profile_json(builder, [0xffu8].as_ptr().cast(), 1),
        lk_status_t::LK_ERR
    );
    assert_eq!(
        lk_client_builder_set_tls_profile_json(ptr::null_mut(), ptr::null(), 0),
        lk_status_t::LK_ERR
    );
    assert!(client_info(builder)["tls"]["client_hello_mirror"].is_null());
    lk_client_builder_free(builder);
    for name in [c"tls-profile-extraction", c"tls-profile-json"] {
        assert!(lk_feature_supported(name.as_ptr()));
    }
    assert!(!lk_feature_supported(c"tls-mirror".as_ptr()));
}

#[test]
fn extracted_and_edited_profile_drives_a_verified_local_tls_http_request() {
    let mut source = lkrequest::lktls::profile::presets::chrome_131();
    source.alpn_protocols = vec!["http/1.1".into()];
    source.alps_protocols = None;
    let hello = ClientHelloBuilder::new(&source, "localhost")
        .build()
        .unwrap();
    let mut profile = extract(&hello.message)["profile"].clone();
    profile["extensions"].as_array_mut().unwrap().push(json!({
        "extension_type": 0xfa12,
        "source": {"type": "raw_bytes", "data": "010203"},
    }));
    let serialized = profile.to_string();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let mut config = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.cert.der().clone()], key.into())
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut record = vec![0; 5];
        tcp.read_exact(&mut record).unwrap();
        let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
        record.resize(5 + length, 0);
        tcp.read_exact(&mut record[5..]).unwrap();
        let observed = lkprofile::parse_client_hello(&record).unwrap();
        assert!(observed
            .extensions
            .iter()
            .any(|ext| { ext.extension_type == 0xfa12 && ext.data == [1, 2, 3] }));
        let mut connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        connection.read_tls(&mut Cursor::new(record)).unwrap();
        connection.process_new_packets().unwrap();
        let mut tls = rustls::StreamOwned::new(connection, tcp);
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut byte).unwrap();
            request.extend_from_slice(&byte);
            assert!(request.len() < 16384);
        }
        assert!(request.starts_with(b"GET /extracted HTTP/1.1\r\n"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        tls.flush().unwrap();
    });

    let builder = lk_client_builder_new();
    assert_eq!(
        lk_client_builder_set_tls_profile_json(
            builder,
            serialized.as_ptr().cast(),
            serialized.len()
        ),
        lk_status_t::LK_OK
    );
    let der = certificate.cert.der();
    assert_eq!(
        lk_client_builder_set_use_native_certs(builder, false),
        lk_status_t::LK_OK
    );
    assert_eq!(
        lk_client_builder_add_ca_cert_memory(builder, der.as_ptr(), der.len()),
        lk_status_t::LK_OK
    );
    assert_eq!(
        lk_client_builder_set_timeout_total(builder, 10000),
        lk_status_t::LK_OK
    );
    let mut client = ptr::null_mut();
    let mut error = ptr::null_mut();
    assert_eq!(
        lk_client_builder_build(builder, &mut client, &mut error),
        lk_status_t::LK_OK
    );
    lk_client_builder_free(builder);
    let mut session = ptr::null_mut();
    assert_eq!(
        lk_session_new(client, &mut session, &mut error),
        lk_status_t::LK_OK
    );
    let url = format!("https://localhost:{port}/extracted");
    let mut request = ptr::null_mut();
    assert_eq!(
        lk_request_new(
            session,
            c"GET".as_ptr(),
            3,
            url.as_ptr().cast(),
            url.len(),
            &mut request,
            &mut error
        ),
        lk_status_t::LK_OK
    );
    let mut response = ptr::null_mut();
    let status = lk_request_send(request, &mut response, &mut error);
    let message = if error.is_null() {
        String::new()
    } else {
        let mut message = ptr::null();
        let mut len = 0;
        lk_error_message(error, &mut message, &mut len);
        String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(message.cast::<u8>(), len) })
            .into_owned()
    };
    assert_eq!(status, lk_status_t::LK_OK, "{message}");
    assert_eq!(lk_response_status(response), 200);
    lk_response_free(response);
    lk_request_free(request);
    lk_session_free(session);
    lk_client_free(client);
    server.join().unwrap();
}
