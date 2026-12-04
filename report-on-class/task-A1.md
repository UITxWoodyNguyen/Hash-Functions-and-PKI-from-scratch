# NT219 - LAB 05 - Task on class

## Source code gốc (Dùng để build `.dll/.so`)

```c++
// nt_hash.cpp -- NT2205 Lab 05: a tiny hash library on top of OpenSSL 3 EVP.
// One file, no header: the export macro is defined right here.
// (Exercise A6 moves the macro and the declarations into nt_hash.h.)
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <cstdio>
#include <cstddef>
 
// ---- export macro: make the functions visible outside the .dll / .so -------------
#if defined(_WIN32)
  #define NT_API extern "C" __declspec(dllexport)
#else
  #define NT_API extern "C" __attribute__((visibility("default")))
#endif
 
// Feed data to an already-initialised context and produce the result.
static int finish(EVP_MD_CTX *ctx, const EVP_MD *md, unsigned char *out, size_t *outlen) {
    if (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF)              // SHAKE128 / SHAKE256
        return EVP_DigestFinalXOF(ctx, out, *outlen);           // caller chooses the length
    unsigned int n = 0;
    int ok = EVP_DigestFinal_ex(ctx, out, &n);                 // fixed-length digest
    *outlen = n;
    return ok;
}
 
// alg: "SHA256", "SHA512-256", "SHA3-256", "SHAKE128", ... (any OpenSSL digest name)
// SHA-2/SHA-3: *outlen receives the digest size (out must hold 64 bytes).
// SHAKE: *outlen is the requested output length. Returns 1 on success, 0 on error.
NT_API int nt_digest(const char *alg, const unsigned char *msg, size_t len,
                     unsigned char *out, size_t *outlen) {
    EVP_MD *md = EVP_MD_fetch(nullptr, alg, nullptr);         // OpenSSL 3 provider lookup
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = md && ctx
          && EVP_DigestInit_ex(ctx, md, nullptr)
          && EVP_DigestUpdate(ctx, msg, len)
          && finish(ctx, md, out, outlen);
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    return ok;
}
 
NT_API int nt_digest_file(const char *alg, const char *path,
                          unsigned char *out, size_t *outlen) {
    FILE *f = std::fopen(path, "rb");
    if (!f) return 0;
    EVP_MD *md = EVP_MD_fetch(nullptr, alg, nullptr);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = md && ctx && EVP_DigestInit_ex(ctx, md, nullptr);
    unsigned char buf[1 << 16];
    size_t n;
    while (ok && (n = std::fread(buf, 1, sizeof buf, f)) > 0)  // streaming: any file size
        ok = EVP_DigestUpdate(ctx, buf, n);
    ok = ok && !std::ferror(f) && finish(ctx, md, out, outlen);
    std::fclose(f);
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    return ok;
}
 
NT_API const char *nt_openssl_version(void) { return OpenSSL_version(OPENSSL_VERSION); }
```

## Edit source code to build `.exe`

Add macro để rẽ nhánh nếu chọn build thành `.exe`:

```c++
#if defined(NT_BUILD_DLL)
  #if defined(_WIN32)
    #define NT_API extern "C" __declspec(dllexport)
  #else
    #define NT_API extern "C" __attribute__((visibility("default")))
  #endif
#else
  #define NT_API extern "C"
#endif
```

Thêm block `#ifndef NT_BUILD_DLL ... #endif` để chạy giao diện CLI cho `.exe`:

```c++
#ifndef NT_BUILD_DLL
#include <cstring>
#include <cstdlib>
#include <vector>

static void print_usage(const char *prog) {
    std::fprintf(stderr,
        "Usage:\n"
        "  %s --version\n"
        "  %s <alg> -s <text> [xof_len]\n"
        "  %s <alg> <file_path> [xof_len]\n"
        "Examples:\n"
        "  %s SHA256 -s \"hello world\"\n"
        "  %s SHAKE128 test.bin 32\n",
        prog, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
        std::printf("%s\n", nt_openssl_version());
        return 0;
    }

    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    const char *alg = argv[1];
    bool is_string = (std::strcmp(argv[2], "-s") == 0);

    if (is_string && argc < 4) {
        print_usage(argv[0]);
        return 1;
    }

    const char *target = is_string ? argv[3] : argv[2];
    int len_arg_idx = is_string ? 4 : 3;

    // Mặc định 64 byte (đủ cho SHA-2/SHA-3); nếu có truyền xof_len thì dùng cho SHAKE
    size_t outlen = (argc > len_arg_idx) ? std::strtoull(argv[len_arg_idx], nullptr, 10) : 64;
    if (outlen == 0) outlen = 32;

    std::vector<unsigned char> out(outlen < 64 ? 64 : outlen);

    int ok = is_string
        ? nt_digest(alg, reinterpret_cast<const unsigned char *>(target), std::strlen(target), out.data(), &outlen)
        : nt_digest_file(alg, target, out.data(), &outlen);

    if (!ok) {
        std::fprintf(stderr, "Error: failed to compute %s for '%s'\n", alg, target);
        return 1;
    }

    for (size_t i = 0; i < outlen; ++i)
        std::printf("%02x", out[i]);
    std::printf("\n");
    return 0;
}
#endif
```

## Kết quả build

![alt text](image-2.png)

![alt text](image-3.png)