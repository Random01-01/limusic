//! At-rest protection for locally stored credentials and account identity metadata using Windows
//! DPAPI.
//!
//! Sensitive settings (`session_cookie`, `limusic_token`, `device_link`, `lastfm_session_key`,
//! `listenbrainz_token`, `account_json`, `selected_identity_json`, `data_sync_id`,
//! `visitor_data`) and saved `accounts` credential/identity columns are encrypted under the active
//! Windows user account via `CryptProtectData` before hitting `limusic.sqlite`. On non-Windows
//! hosts this module passes plaintext through so cross-platform unit tests and Linux/macOS builds
//! continue to work unchanged.

pub const SECRET_SETTINGS: [&str; 9] = [
    "session_cookie",
    "limusic_token",
    "device_link",
    "lastfm_session_key",
    "listenbrainz_token",
    "account_json",
    "selected_identity_json",
    "data_sync_id",
    "visitor_data",
];

const DPAPI_PREFIX: &str = "dpapi:v1:";
#[cfg(windows)]
const ENTROPY: &[u8] = b"limusic-personal-dpapi-v1";

pub fn is_secret_key(key: &str) -> bool {
    SECRET_SETTINGS.contains(&key)
}

pub fn is_protected(value: &str) -> bool {
    value.starts_with(DPAPI_PREFIX)
}

pub fn protect(plaintext: &str) -> String {
    if plaintext.is_empty() || is_protected(plaintext) {
        return plaintext.to_owned();
    }
    #[cfg(windows)]
    {
        use base64::Engine as _;
        match win_dpapi::encrypt(plaintext.as_bytes(), ENTROPY) {
            Ok(cipher) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(cipher);
                format!("{DPAPI_PREFIX}{encoded}")
            }
            Err(err) => {
                tracing::error!(error = err, "DPAPI encrypt failed; refusing plaintext write");
                String::new()
            }
        }
    }
    #[cfg(not(windows))]
    {
        plaintext.to_owned()
    }
}

pub fn unprotect(stored: &str) -> Option<String> {
    if stored.is_empty() {
        return Some(String::new());
    }
    if let Some(b64) = stored.strip_prefix(DPAPI_PREFIX) {
        #[cfg(windows)]
        {
            use base64::Engine as _;
            let cipher = match base64::engine::general_purpose::STANDARD.decode(b64) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "invalid base64 in DPAPI secret");
                    return None;
                }
            };
            let plain = match win_dpapi::decrypt(&cipher, ENTROPY) {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(error = err, "DPAPI decrypt failed");
                    return None;
                }
            };
            match String::from_utf8(plain) {
                Ok(s) => Some(s),
                Err(e) => {
                    tracing::warn!(error = %e, "DPAPI secret is not valid UTF-8");
                    None
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = b64;
            tracing::warn!("cannot decrypt Windows DPAPI secret on this OS");
            None
        }
    } else {
        Some(stored.to_owned())
    }
}

pub fn protect_opt(plaintext: Option<&str>) -> Option<String> {
    plaintext.map(protect)
}

pub fn unprotect_opt(stored: Option<String>) -> Option<String> {
    stored.and_then(|raw| unprotect(&raw))
}

#[cfg(windows)]
mod win_dpapi {
    use std::ffi::c_void;

    #[repr(C)]
    struct CryptIntegerBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const CryptIntegerBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const CryptIntegerBlob,
            pv_reserved: *const c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut CryptIntegerBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const CryptIntegerBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const CryptIntegerBlob,
            pv_reserved: *const c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut CryptIntegerBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    pub fn encrypt(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, &'static str> {
        let cb_in = u32::try_from(plaintext.len()).map_err(|_| "plaintext too large")?;
        let cb_ent = u32::try_from(entropy.len()).map_err(|_| "entropy too large")?;
        let data_in = CryptIntegerBlob { cb_data: cb_in, pb_data: plaintext.as_ptr().cast_mut() };
        let ent_blob = CryptIntegerBlob { cb_data: cb_ent, pb_data: entropy.as_ptr().cast_mut() };
        let mut data_out = CryptIntegerBlob { cb_data: 0, pb_data: std::ptr::null_mut() };

        // SAFETY: `data_in` and `ent_blob` point to valid immutable buffers for the duration of
        // the call; `data_out` is populated by CryptProtectData and freed with `LocalFree` below.
        let ok = unsafe {
            CryptProtectData(
                &data_in,
                std::ptr::null(),
                &ent_blob,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return Err("CryptProtectData failed");
        }
        // SAFETY: `data_out.pb_data` is valid for `data_out.cb_data` bytes until `LocalFree`.
        let out = unsafe {
            let slice = std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            let copied = slice.to_vec();
            LocalFree(data_out.pb_data.cast());
            copied
        };
        Ok(out)
    }

    pub fn decrypt(ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, &'static str> {
        let cb_in = u32::try_from(ciphertext.len()).map_err(|_| "ciphertext too large")?;
        let cb_ent = u32::try_from(entropy.len()).map_err(|_| "entropy too large")?;
        let data_in = CryptIntegerBlob { cb_data: cb_in, pb_data: ciphertext.as_ptr().cast_mut() };
        let ent_blob = CryptIntegerBlob { cb_data: cb_ent, pb_data: entropy.as_ptr().cast_mut() };
        let mut data_out = CryptIntegerBlob { cb_data: 0, pb_data: std::ptr::null_mut() };

        // SAFETY: `data_in` and `ent_blob` point to valid buffers for the call; `ppsz_data_descr`
        // is null so no descriptor allocation occurs; `data_out` is freed with `LocalFree`.
        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                std::ptr::null_mut(),
                &ent_blob,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return Err("CryptUnprotectData failed");
        }
        // SAFETY: `data_out.pb_data` is valid for `data_out.cb_data` bytes until `LocalFree`.
        let out = unsafe {
            let slice = std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            let copied = slice.to_vec();
            LocalFree(data_out.pb_data.cast());
            copied
        };
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_values_pass_through() {
        assert_eq!(protect(""), "");
        assert_eq!(unprotect(""), Some(String::new()));
        assert!(!is_protected(""));
    }

    #[test]
    fn secret_key_detection_matches_expected_keys() {
        for key in SECRET_SETTINGS {
            assert!(is_secret_key(key), "{key} should be treated as secret");
        }
        assert!(!is_secret_key("volume"));
        assert!(!is_secret_key("lyrics_providers"));
    }

    #[test]
    fn invalid_dpapi_payload_returns_none() {
        assert_eq!(unprotect("dpapi:v1:not-valid-base64!!!"), None);
        assert_eq!(unprotect("dpapi:v1:YWJj"), None);
    }

    #[test]
    fn legacy_plaintext_unprotects_for_migration() {
        assert_eq!(unprotect("SAPISID=legacy"), Some("SAPISID=legacy".into()));
    }

    #[test]
    fn round_trip_protection_is_idempotent() {
        let secret = "SAPISID=abc; __Secure-3PAPISID=xyz";
        let protected = protect(secret);
        #[cfg(windows)]
        {
            assert!(is_protected(&protected));
            assert!(!protected.contains("SAPISID=abc"));
            assert_eq!(protect(&protected), protected);
        }
        assert_eq!(unprotect(&protected), Some(secret.to_owned()));
    }

    #[test]
    fn optional_helpers_round_trip_and_preserve_none() {
        assert_eq!(protect_opt(None), None);
        assert_eq!(unprotect_opt(None), None);
        let sample = r#"{"email":"a@b.com"}"#;
        let protected = protect_opt(Some(sample));
        #[cfg(windows)]
        {
            let raw = protected.as_deref().unwrap();
            assert!(is_protected(raw));
            assert!(!raw.contains("a@b.com"));
        }
        assert_eq!(unprotect_opt(protected).as_deref(), Some(sample));
    }
}
