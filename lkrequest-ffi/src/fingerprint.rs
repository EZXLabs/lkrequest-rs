use std::ffi::c_char;
use std::ptr;

use crate::abi::lk_status_t;
use crate::conv::{read_bytes, read_string_parts};
use crate::error::FfiError;
use crate::handles::lk_error_t;
use crate::panic::catch_status;

/// Extract an editable TLS profile, observations and review notes as JSON.
/// Input is one complete ClientHello handshake or its complete TLS records,
/// not a PCAP file. This operation performs no network I/O or strict mirroring.
///
/// Pass NULL / 0 for out_json / out_json_capacity to query the JSON byte length.
/// out_json_len is required and excludes the terminating NUL. To copy the JSON,
/// provide a caller-owned buffer with at least out_json_len + 1 bytes. A smaller
/// buffer returns LK_ERR_RESOURCE_LIMIT_EXCEEDED and the required JSON length;
/// no partial JSON is written. Other errors set the length to zero.
#[no_mangle]
pub extern "C" fn lk_tls_profile_extract_json(
    name_ptr: *const c_char,
    name_len: usize,
    client_hello_ptr: *const u8,
    client_hello_len: usize,
    out_json: *mut c_char,
    out_json_capacity: usize,
    out_json_len: *mut usize,
    out_err: *mut *mut lk_error_t,
) -> lk_status_t {
    catch_status(out_err, || unsafe {
        if !out_json.is_null() && out_json_capacity > 0 {
            *out_json = 0;
        }
        if out_json_len.is_null() {
            return Err(FfiError::invalid_argument("out_json_len is null"));
        }
        *out_json_len = 0;
        if out_json.is_null() && out_json_capacity > 0 {
            return Err(FfiError::invalid_argument(
                "out_json is null while capacity > 0",
            ));
        }
        let name = read_string_parts(name_ptr, name_len, "profile name")?;
        let bytes = read_bytes(client_hello_ptr, client_hello_len, "ClientHello")?;
        let extraction = lkprofile::extract_tls_profile(&name, &bytes)
            .map_err(|err| FfiError::invalid_argument(format!("invalid ClientHello: {err}")))?;
        let json = serde_json::to_vec(&extraction)
            .map_err(|err| FfiError::invalid_config(format!("serialize TLS extraction: {err}")))?;
        *out_json_len = json.len();
        if out_json.is_null() {
            return Ok(());
        }
        if out_json_capacity <= json.len() {
            return Err(FfiError::resource_limit_exceeded(
                "TLS extraction output requires JSON length + 1 bytes",
            ));
        }
        ptr::copy_nonoverlapping(json.as_ptr(), out_json.cast::<u8>(), json.len());
        *out_json.add(json.len()) = 0;
        Ok(())
    })
}
