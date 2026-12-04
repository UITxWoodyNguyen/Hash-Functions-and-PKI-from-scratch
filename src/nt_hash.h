#pragma once
#include <stddef.h>

#ifdef _WIN32
#ifdef NT_HASH_BUILD
#define NT_API __declspec(dllexport)
#else
#define NT_API __declspec(dllimport)
#endif
#else
#define NT_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct nt_ctx nt_ctx_t;

/*
 * alg: "SHA224", "SHA256", "SHA384", "SHA512", "SHA512-256",
 *      "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"
 * For SHA-2/SHA-3, *out_len receives the digest size (out must hold at least 64 bytes).
 * For SHAKE, *out_len is the requested output length (input and output).
 * Returns 1 on success, 0 on error.
 */
NT_API int nt_digest(
    const char* algorithm,
    const unsigned char* data,
    size_t data_len,
    unsigned char* out,
    size_t* out_len
);

NT_API int nt_digest_file(
    const char* algorithm,
    const char* path,
    unsigned char* out,
    size_t* out_len
);

/* Context API (Task B3): fetch EVP_MD once and reuse across update/final calls. */
NT_API nt_ctx_t* nt_ctx_new(const char* algorithm);
NT_API int nt_ctx_update(nt_ctx_t* ctx, const unsigned char* data, size_t data_len);
NT_API int nt_ctx_final(nt_ctx_t* ctx, unsigned char* out, size_t* out_len);
NT_API void nt_ctx_free(nt_ctx_t* ctx);

NT_API const char* nt_openssl_version(void);

#ifdef __cplusplus
}
#endif
