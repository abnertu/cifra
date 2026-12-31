//! The declarations of the libsodium functions that this crate calls.
//!
//! Each one has its C prototype from `sodium.h` beside it. Compare a new declaration with the
//! bindings of `libsodium-sys-stable`, because no compiler checks one against the header.

use core::ffi::{c_int, c_uchar, c_ulonglong, c_void};

#[link(name = "sodium")]
unsafe extern "C" {
    /// `int sodium_init(void);`
    pub fn sodium_init() -> c_int;

    /// `void randombytes_buf(void * const buf, const size_t size);`
    pub fn randombytes_buf(buf: *mut c_void, size: usize);

    /// `int crypto_generichash(unsigned char *out, size_t outlen, const unsigned char *in, unsigned long long inlen, const unsigned char *key, size_t keylen);`
    pub fn crypto_generichash(
        out: *mut c_uchar,
        outlen: usize,
        in_: *const c_uchar,
        inlen: c_ulonglong,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int;

    /// `size_t crypto_generichash_bytes(void);`
    pub fn crypto_generichash_bytes() -> usize;
}
