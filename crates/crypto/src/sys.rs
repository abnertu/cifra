//! The declarations of the libsodium functions that this crate calls.
//!
//! Each one has its C prototype from `sodium.h` beside it. Compare a new declaration with the
//! bindings of `libsodium-sys-stable`, because no compiler checks one against the header.

use core::ffi::{c_char, c_int, c_uchar, c_ulonglong, c_void};

#[link(name = "sodium")]
unsafe extern "C" {
    /// `int sodium_init(void);`
    pub fn sodium_init() -> c_int;

    /// `void randombytes_buf(void * const buf, const size_t size);`
    pub fn randombytes_buf(buf: *mut c_void, size: usize);

    /// `int crypto_pwhash(unsigned char * const out, unsigned long long outlen, const char * const passwd, unsigned long long passwdlen, const unsigned char * const salt, unsigned long long opslimit, size_t memlimit, int alg);`
    pub fn crypto_pwhash(
        out: *mut c_uchar,
        outlen: c_ulonglong,
        passwd: *const c_char,
        passwdlen: c_ulonglong,
        salt: *const c_uchar,
        opslimit: c_ulonglong,
        memlimit: usize,
        alg: c_int,
    ) -> c_int;

    /// `int crypto_aead_xchacha20poly1305_ietf_encrypt(unsigned char *c, unsigned long long *clen_p, const unsigned char *m, unsigned long long mlen, const unsigned char *ad, unsigned long long adlen, const unsigned char *nsec, const unsigned char *npub, const unsigned char *k);`
    pub fn crypto_aead_xchacha20poly1305_ietf_encrypt(
        c: *mut c_uchar,
        clen_p: *mut c_ulonglong,
        m: *const c_uchar,
        mlen: c_ulonglong,
        ad: *const c_uchar,
        adlen: c_ulonglong,
        nsec: *const c_uchar,
        npub: *const c_uchar,
        k: *const c_uchar,
    ) -> c_int;

    /// `int crypto_aead_xchacha20poly1305_ietf_decrypt(unsigned char *m, unsigned long long *mlen_p, unsigned char *nsec, const unsigned char *c, unsigned long long clen, const unsigned char *ad, unsigned long long adlen, const unsigned char *npub, const unsigned char *k);`
    pub fn crypto_aead_xchacha20poly1305_ietf_decrypt(
        m: *mut c_uchar,
        mlen_p: *mut c_ulonglong,
        nsec: *mut c_uchar,
        c: *const c_uchar,
        clen: c_ulonglong,
        ad: *const c_uchar,
        adlen: c_ulonglong,
        npub: *const c_uchar,
        k: *const c_uchar,
    ) -> c_int;

    /// `int crypto_kdf_derive_from_key(unsigned char *subkey, size_t subkey_len, uint64_t subkey_id, const char ctx[crypto_kdf_CONTEXTBYTES], const unsigned char key[crypto_kdf_KEYBYTES]);`
    pub fn crypto_kdf_derive_from_key(
        subkey: *mut c_uchar,
        subkey_len: usize,
        subkey_id: u64,
        ctx: *const c_char,
        key: *const c_uchar,
    ) -> c_int;

    /// `int crypto_generichash(unsigned char *out, size_t outlen, const unsigned char *in, unsigned long long inlen, const unsigned char *key, size_t keylen);`
    pub fn crypto_generichash(
        out: *mut c_uchar,
        outlen: usize,
        in_: *const c_uchar,
        inlen: c_ulonglong,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int;

    /// `void *sodium_malloc(const size_t size);`
    pub fn sodium_malloc(size: usize) -> *mut c_void;

    /// `void sodium_free(void *ptr);`
    pub fn sodium_free(ptr: *mut c_void);

    /// `int sodium_mprotect_readonly(void *ptr);`
    pub fn sodium_mprotect_readonly(ptr: *mut c_void) -> c_int;

    /// `int sodium_mlock(void * const addr, const size_t len);`
    pub fn sodium_mlock(addr: *mut c_void, len: usize) -> c_int;

    /// `int sodium_memcmp(const void * const b1_, const void * const b2_, size_t len);`
    pub fn sodium_memcmp(b1_: *const c_void, b2_: *const c_void, len: usize) -> c_int;

    /// `int sodium_pad(size_t *padded_buflen_p, unsigned char *buf, size_t unpadded_buflen, size_t blocksize, size_t max_buflen);`
    pub fn sodium_pad(
        padded_buflen_p: *mut usize,
        buf: *mut c_uchar,
        unpadded_buflen: usize,
        blocksize: usize,
        max_buflen: usize,
    ) -> c_int;

    /// `int sodium_unpad(size_t *unpadded_buflen_p, const unsigned char *buf, size_t padded_buflen, size_t blocksize);`
    pub fn sodium_unpad(
        unpadded_buflen_p: *mut usize,
        buf: *const c_uchar,
        padded_buflen: usize,
        blocksize: usize,
    ) -> c_int;

    /// `int crypto_pwhash_alg_argon2id13(void);`
    pub fn crypto_pwhash_alg_argon2id13() -> c_int;

    /// `size_t crypto_pwhash_saltbytes(void);`
    pub fn crypto_pwhash_saltbytes() -> usize;

    /// `size_t crypto_aead_xchacha20poly1305_ietf_keybytes(void);`
    pub fn crypto_aead_xchacha20poly1305_ietf_keybytes() -> usize;

    /// `size_t crypto_aead_xchacha20poly1305_ietf_npubbytes(void);`
    pub fn crypto_aead_xchacha20poly1305_ietf_npubbytes() -> usize;

    /// `size_t crypto_aead_xchacha20poly1305_ietf_abytes(void);`
    pub fn crypto_aead_xchacha20poly1305_ietf_abytes() -> usize;

    /// `size_t crypto_kdf_keybytes(void);`
    pub fn crypto_kdf_keybytes() -> usize;

    /// `size_t crypto_kdf_contextbytes(void);`
    pub fn crypto_kdf_contextbytes() -> usize;

    /// `size_t crypto_generichash_bytes(void);`
    pub fn crypto_generichash_bytes() -> usize;

    /// `size_t crypto_generichash_keybytes_min(void);`
    pub fn crypto_generichash_keybytes_min() -> usize;

    /// `size_t crypto_generichash_keybytes_max(void);`
    pub fn crypto_generichash_keybytes_max() -> usize;
}
