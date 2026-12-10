#![forbid(unsafe_code)]

pub mod event;
pub mod inspect;
pub mod scan;
pub mod semantic;

/// Install the lightweight `ring` crypto provider once for `ureq` + `rustls` HTTPS requests.
/// Uses `ring` rather than `aws-lc-rs` to stay `<5MB` without CMake/NASM build dependencies.
#[allow(deprecated)]
pub(crate) fn ensure_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
