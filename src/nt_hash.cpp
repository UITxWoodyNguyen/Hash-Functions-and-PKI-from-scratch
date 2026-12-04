#ifndef NT_HASH_BUILD
#define NT_HASH_BUILD
#endif

#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/types.h>

#include "nt_hash.h"

#include <cstdio>
#include <fstream>
#include <memory>
#include <new>
#include <vector>

using MdCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

struct nt_ctx {
    EVP_MD* md = nullptr;
    EVP_MD_CTX* ctx = nullptr;
};

static EVP_MD* fetch_md(const char* algorithm) {
    if (!algorithm) {
        return nullptr;
    }
    return EVP_MD_fetch(nullptr, algorithm, nullptr);
}

static int finalize_digest(
    EVP_MD_CTX* ctx,
    const EVP_MD* md,
    unsigned char* out,
    size_t* out_len
) {
    if (!ctx || !md || !out || !out_len) {
        return 0;
    }

    if (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) {
        if (*out_len == 0 || *out_len > 64 * 1024 * 1024) {
            return 0;
        }
        if (EVP_DigestFinalXOF(ctx, out, *out_len) != 1) {
            return 0;
        }
        return 1;
    }

    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(ctx, out, &digest_len) != 1) {
        return 0;
    }
    *out_len = digest_len;
    return 1;
}

extern "C" NT_API int nt_digest(
    const char* algorithm,
    const unsigned char* data,
    size_t data_len,
    unsigned char* out,
    size_t* out_len
) {
    std::unique_ptr<EVP_MD, decltype(&EVP_MD_free)> md(
        fetch_md(algorithm),
        EVP_MD_free
    );
    MdCtx ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!md || !ctx || !out || !out_len || (!data && data_len > 0)) {
        return 0;
    }

    if (EVP_DigestInit_ex(ctx.get(), md.get(), nullptr) != 1) {
        return 0;
    }
    if (data_len > 0 &&
        EVP_DigestUpdate(ctx.get(), data, data_len) != 1) {
        return 0;
    }

    if (!(EVP_MD_get_flags(md.get()) & EVP_MD_FLAG_XOF)) {
        *out_len = static_cast<size_t>(EVP_MD_get_size(md.get()));
    }
    return finalize_digest(ctx.get(), md.get(), out, out_len);
}

extern "C" NT_API int nt_digest_file(
    const char* algorithm,
    const char* path,
    unsigned char* out,
    size_t* out_len
) {
    if (!algorithm || !path || !out || !out_len) {
        return 0;
    }

    std::unique_ptr<EVP_MD, decltype(&EVP_MD_free)> md(
        fetch_md(algorithm),
        EVP_MD_free
    );
    MdCtx ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!md || !ctx) {
        return 0;
    }

    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return 0;
    }

    if (EVP_DigestInit_ex(ctx.get(), md.get(), nullptr) != 1) {
        return 0;
    }

    std::vector<char> buffer(64 * 1024);
    while (file.read(buffer.data(), static_cast<std::streamsize>(buffer.size())) || file.gcount() > 0) {
        if (EVP_DigestUpdate(
                ctx.get(),
                buffer.data(),
                static_cast<size_t>(file.gcount())
            ) != 1) {
            return 0;
        }
    }

    if (!(EVP_MD_get_flags(md.get()) & EVP_MD_FLAG_XOF)) {
        *out_len = static_cast<size_t>(EVP_MD_get_size(md.get()));
    }
    return finalize_digest(ctx.get(), md.get(), out, out_len);
}

extern "C" NT_API nt_ctx_t* nt_ctx_new(const char* algorithm) {
    EVP_MD* md = fetch_md(algorithm);
    if (!md) {
        return nullptr;
    }
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
        return nullptr;
    }
    nt_ctx_t* handle = new (std::nothrow) nt_ctx{md, ctx};
    if (!handle) {
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
        return nullptr;
    }
    return handle;
}

extern "C" NT_API int nt_ctx_update(
    nt_ctx_t* ctx,
    const unsigned char* data,
    size_t data_len
) {
    if (!ctx || !ctx->ctx || (!data && data_len > 0)) {
        return 0;
    }
    if (data_len == 0) {
        return 1;
    }
    return EVP_DigestUpdate(ctx->ctx, data, data_len) == 1 ? 1 : 0;
}

extern "C" NT_API int nt_ctx_final(
    nt_ctx_t* ctx,
    unsigned char* out,
    size_t* out_len
) {
    if (!ctx || !ctx->ctx || !ctx->md || !out || !out_len) {
        return 0;
    }
    if (!(EVP_MD_get_flags(ctx->md) & EVP_MD_FLAG_XOF)) {
        *out_len = static_cast<size_t>(EVP_MD_get_size(ctx->md));
    }
    if (finalize_digest(ctx->ctx, ctx->md, out, out_len) != 1) {
        return 0;
    }
    // Reset context so callers can reuse the fetched EVP_MD and EVP_MD_CTX
    return EVP_DigestInit_ex(ctx->ctx, ctx->md, nullptr) == 1 ? 1 : 0;
}

extern "C" NT_API void nt_ctx_free(nt_ctx_t* ctx) {
    if (!ctx) {
        return;
    }
    EVP_MD_CTX_free(ctx->ctx);
    EVP_MD_free(ctx->md);
    delete ctx;
}

extern "C" NT_API const char* nt_openssl_version(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}
