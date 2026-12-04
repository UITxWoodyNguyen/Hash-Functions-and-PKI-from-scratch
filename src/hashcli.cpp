// hashcli.cpp -- command-line front end that links against nt_hash (.dll/.so)
// hashcli <ALG> -s "text" [-l N]   hash a string
// hashcli <ALG> -f file   [-l N]   hash a file (streaming)
// hashcli <ALG> --bench   [-l N]   MB/s on a 64 MiB buffer
// hashcli --version                print OpenSSL version
#include "nt_hash.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static void print_hex(const unsigned char* p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        std::printf("%02x", p[i]);
    }
    std::printf("\n");
}

static void print_usage(const char* prog) {
    std::fprintf(
        stderr,
        "usage: %s ALG (-s TEXT | -f FILE | --bench) [-l OUTLEN]\n"
        "       %s --version\n",
        prog,
        prog
    );
}

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
        std::printf("%s\n", nt_openssl_version());
        return 0;
    }

    if (argc < 3) {
        print_usage(argv[0]);
        return 2;
    }

    const char* alg = argv[1];
    size_t outlen = 32;  // used only by SHAKE128 / SHAKE256
    const char* mode = nullptr;
    const char* target = nullptr;

    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "-l") == 0) {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 2;
            }
            outlen = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "-s") == 0 || std::strcmp(argv[i], "-f") == 0) {
            if (i + 1 >= argc) {
                print_usage(argv[0]);
                return 2;
            }
            mode = argv[i];
            target = argv[++i];
        } else if (std::strcmp(argv[i], "--bench") == 0) {
            mode = argv[i];
        } else {
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!mode) {
        print_usage(argv[0]);
        return 2;
    }

    std::vector<unsigned char> out(outlen > 64 ? outlen : 64);
    int ok = 0;

    if (std::strcmp(mode, "-s") == 0) {
        ok = nt_digest(
            alg,
            reinterpret_cast<const unsigned char*>(target),
            std::strlen(target),
            out.data(),
            &outlen
        );
    } else if (std::strcmp(mode, "-f") == 0) {
        ok = nt_digest_file(alg, target, out.data(), &outlen);
    } else if (std::strcmp(mode, "--bench") == 0) {
        std::vector<unsigned char> buf(64u << 20, 0xA5);
        auto t0 = std::chrono::steady_clock::now();
        ok = nt_digest(alg, buf.data(), buf.size(), out.data(), &outlen);
        double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        if (ok) {
            double mbps = (s > 0.0) ? (64.0 / s) : 0.0;
            std::printf("%-11s %8.1f MB/s  ", alg, mbps);
        }
    }

    if (!ok) {
        std::fprintf(stderr, "error: unknown algorithm or I/O failure\n");
        return 1;
    }

    print_hex(out.data(), outlen);
    return 0;
}
