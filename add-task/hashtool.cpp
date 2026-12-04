
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cerrno>
#include <iostream>
#include <iomanip>
#include <string>
#include <vector>

// ============================================================
// 1. BUILD / API CONFIGURATION
// ============================================================
//
// Select exactly one build target:
//
//   -DNT_BUILD_EXE : Build hashtool.exe
//   -DNT_BUILD_DLL : Build hashtool.dll (Windows)
//                    or libhashtool.so (Linux)
//
// The DLL/SO exports the C API.
// The executable includes main() instead.
//
// ============================================================

#if defined(NT_BUILD_EXE) && defined(NT_BUILD_DLL)
    #error "Select only one: NT_BUILD_EXE or NT_BUILD_DLL"
#elif !defined(NT_BUILD_EXE) && !defined(NT_BUILD_DLL)
    #error "Define NT_BUILD_EXE or NT_BUILD_DLL"
#endif

#if defined(NT_BUILD_DLL)

    #if defined(_WIN32)
        #define NT_API extern "C" __declspec(dllexport)
    #else
        #define NT_API extern "C" __attribute__((visibility("default")))
    #endif

#else

    // Normal executable build: no DLL export required.
    #define NT_API extern "C"

#endif


// ============================================================
// 2. HASH IMPLEMENTATION
// ============================================================

// ------------------------------------------------------------
// 2.1 Finalize a digest
//
// For fixed-length algorithms:
//   - OpenSSL determines the digest length.
//   - *out_len receives the actual output length.
//
// For XOF algorithms (SHAKE):
//   - *out_len specifies the requested output length.
//   - The requested number of bytes is generated.
//
// Examples:
//   SHA256 -> fixed 32 bytes
//   SHA512 -> fixed 64 bytes
//   SHAKE128 -> variable output length
//   SHAKE256 -> variable output length
// ------------------------------------------------------------

static int finish_digest(
    EVP_MD_CTX* ctx,
    const EVP_MD* md,
    unsigned char* out,
    size_t* out_len
) {
    if (ctx == nullptr || md == nullptr ||
        out == nullptr || out_len == nullptr) {
        return 0;
    }

    const unsigned long flags = EVP_MD_get_flags(md);

    // XOF: Extendable Output Function
    if (flags & EVP_MD_FLAG_XOF) {
        const size_t requested_len = *out_len;

        if (requested_len == 0) {
            return 0;
        }

        if (EVP_DigestFinalXOF(ctx, out, requested_len) != 1) {
            return 0;
        }

        *out_len = requested_len;
        return 1;
    }

    // Fixed-length digest
    unsigned int actual_len = 0;

    if (EVP_DigestFinal_ex(ctx, out, &actual_len) != 1) {
        return 0;
    }

    *out_len = static_cast<size_t>(actual_len);
    return 1;
}


// ------------------------------------------------------------
// 2.2 Hash an in-memory buffer
//
// algorithm : OpenSSL digest name, e.g. "SHA256"
// data      : input data
// data_len  : input size in bytes
// out       : output buffer
// out_len   : output length (see finish_digest)
//
// Return:
//   1 = success
//   0 = failure
// ------------------------------------------------------------

static int digest_memory_impl(
    const char* algorithm,
    const unsigned char* data,
    size_t data_len,
    unsigned char* out,
    size_t* out_len
) {
    if (algorithm == nullptr ||
        out == nullptr ||
        out_len == nullptr ||
        (data == nullptr && data_len != 0)) {
        return 0;
    }

    // EVP_DigestUpdate is given a valid pointer even for
    // an empty message.
    static const unsigned char empty_data = 0;

    if (data == nullptr) {
        data = &empty_data;
    }

    // Fetch the digest implementation from OpenSSL 3.
    EVP_MD* md = EVP_MD_fetch(nullptr, algorithm, nullptr);

    if (md == nullptr) {
        return 0;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();

    if (ctx == nullptr) {
        EVP_MD_free(md);
        return 0;
    }

    int success = 0;

    if (EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
        goto cleanup;
    }

    if (EVP_DigestUpdate(ctx, data, data_len) != 1) {
        goto cleanup;
    }

    if (!finish_digest(ctx, md, out, out_len)) {
        goto cleanup;
    }

    success = 1;

cleanup:
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);

    return success;
}


// ------------------------------------------------------------
// 2.3 Hash a file
//
// The file is read incrementally in 64 KB blocks.
// This avoids loading the entire file into memory.
//
// algorithm : OpenSSL digest name
// filename  : path to input file
// out       : output buffer
// out_len   : output length (see finish_digest)
//
// Return:
//   1 = success
//   0 = failure
// ------------------------------------------------------------

static int digest_file_impl(
    const char* algorithm,
    const char* filename,
    unsigned char* out,
    size_t* out_len
) {
    if (algorithm == nullptr ||
        filename == nullptr ||
        out == nullptr ||
        out_len == nullptr) {
        return 0;
    }

    FILE* file = std::fopen(filename, "rb");

    if (file == nullptr) {
        return 0;
    }

    EVP_MD* md = EVP_MD_fetch(nullptr, algorithm, nullptr);

    if (md == nullptr) {
        std::fclose(file);
        return 0;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();

    if (ctx == nullptr) {
        EVP_MD_free(md);
        std::fclose(file);
        return 0;
    }

    unsigned char buffer[64 * 1024];
    int success = 0;

    if (EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
        goto cleanup;
    }

    while (true) {
        const size_t bytes_read =
            std::fread(buffer, 1, sizeof(buffer), file);

        if (bytes_read > 0) {
            if (EVP_DigestUpdate(ctx, buffer, bytes_read) != 1) {
                goto cleanup;
            }
        }

        if (bytes_read < sizeof(buffer)) {
            if (std::ferror(file)) {
                goto cleanup;
            }

            if (std::feof(file)) {
                break;
            }
        }
    }

    if (!finish_digest(ctx, md, out, out_len)) {
        goto cleanup;
    }

    success = 1;

cleanup:
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    std::fclose(file);

    return success;
}


// ------------------------------------------------------------
// 2.4 OpenSSL version
// ------------------------------------------------------------

static const char* openssl_version_impl() {
    return OpenSSL_version(OPENSSL_VERSION);
}


// ============================================================
// 3. EXPORTED DLL / SO API
// ============================================================
//
// These functions form the public C interface.
//
// They are compiled only for DLL/SO builds.
// The implementation remains in the functions above.
//
// C linkage avoids C++ name mangling, making the API easier
// to call from C, Python ctypes, C#, Java JNI, etc.
//
// ============================================================

#if defined(NT_BUILD_DLL)

NT_API int nt_digest(
    const char* algorithm,
    const unsigned char* data,
    size_t data_len,
    unsigned char* out,
    size_t* out_len
) {
    return digest_memory_impl(
        algorithm, data, data_len, out, out_len
    );
}


NT_API int nt_digest_file(
    const char* algorithm,
    const char* filename,
    unsigned char* out,
    size_t* out_len
) {
    return digest_file_impl(
        algorithm, filename, out, out_len
    );
}


NT_API const char* nt_openssl_version() {
    return openssl_version_impl();
}

#endif


// ============================================================
// 4. COMMAND-LINE APPLICATION
// ============================================================
//
// main() is only needed when building the executable.
//
// DLL/SO builds do not contain main().
//
// Usage:
//
//   hashtool <algorithm> <message> [output_bytes]
//
//   hashtool <algorithm> --file <filename> [output_bytes]
//
// Examples:
//
//   hashtool SHA256 "Hello World"
//
//   hashtool SHA512 "Hello World"
//
//   hashtool SHAKE256 "Hello World" 64
//
//   hashtool SHA256 --file input.txt
//
//   hashtool SHAKE128 --file input.txt 32
//
// ============================================================

#if defined(NT_BUILD_EXE)


// ------------------------------------------------------------
// 4.1 Convert binary digest to hexadecimal
// ------------------------------------------------------------

static void print_hex(
    const unsigned char* data,
    size_t length
) {
    for (size_t i = 0; i < length; ++i) {
        std::cout
            << std::hex
            << std::setw(2)
            << std::setfill('0')
            << static_cast<unsigned int>(data[i]);
    }

    std::cout << std::dec << '\n';
}


// ------------------------------------------------------------
// 4.2 Parse an optional output length
// ------------------------------------------------------------

static bool parse_output_length(
    const char* text,
    size_t& result
) {
    if (text == nullptr || *text == '\0') {
        return false;
    }

    errno = 0;
    char* end = nullptr;

    const unsigned long long value =
        std::strtoull(text, &end, 10);

    if (errno != 0 ||
        end == text ||
        *end != '\0' ||
        value == 0 ||
        value > 4096) {
        return false;
    }

    result = static_cast<size_t>(value);
    return true;
}


// ------------------------------------------------------------
// 4.3 Command-line entry point
// ------------------------------------------------------------

int main(int argc, char* argv[]) {

    if (argc < 3 || argc > 5) {
        std::cerr
            << "Usage:\n"
            << "  hashtool <algorithm> <message> [output_bytes]\n"
            << "  hashtool <algorithm> --file <filename> "
               "[output_bytes]\n\n"
            << "Examples:\n"
            << "  hashtool SHA256 \"Hello World\"\n"
            << "  hashtool SHAKE256 \"Hello World\" 64\n"
            << "  hashtool SHA256 --file input.txt\n";

        return 1;
    }

    const char* algorithm = argv[1];

    const bool file_mode =
        std::strcmp(argv[2], "--file") == 0;

    const char* input = nullptr;
    size_t output_length = 32;

    if (file_mode) {
        if (argc < 4 || argc > 5) {
            std::cerr << "Invalid file-mode arguments.\n";
            return 1;
        }

        input = argv[3];

        if (argc == 5 &&
            !parse_output_length(argv[4], output_length)) {
            std::cerr << "Invalid output length (1..4096).\n";
            return 1;
        }
    }
    else {
        if (argc > 4) {
            std::cerr << "Invalid message-mode arguments.\n";
            return 1;
        }

        input = argv[2];

        if (argc == 4 &&
            !parse_output_length(argv[3], output_length)) {
            std::cerr << "Invalid output length (1..4096).\n";
            return 1;
        }
    }

    unsigned char digest[4096];
    size_t digest_length = output_length;

    int result = 0;

    if (file_mode) {
        result = digest_file_impl(
            algorithm,
            input,
            digest,
            &digest_length
        );
    }
    else {
        const unsigned char* message =
            reinterpret_cast<const unsigned char*>(input);

        const size_t message_length = std::strlen(input);

        result = digest_memory_impl(
            algorithm,
            message,
            message_length,
            digest,
            &digest_length
        );
    }

    if (!result) {
        std::cerr
            << "Hash operation failed.\n"
            << "Check the algorithm name, input, "
               "and OpenSSL configuration.\n";

        return 1;
    }

    std::cout << "OpenSSL: "
              << openssl_version_impl() << '\n';

    std::cout << "Algorithm: "
              << algorithm << '\n';

    std::cout << "Input type: "
              << (file_mode ? "File" : "Memory") << '\n';

    std::cout << "Input: "
              << input << '\n';

    std::cout << "Digest length: "
              << digest_length << " bytes\n";

    std::cout << "Digest: ";
    print_hex(digest, digest_length);

    return 0;
}

#endif  // NT_BUILD_EXE
