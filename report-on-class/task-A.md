# NT219 - LAB 5 - TASK ON CLASS
> Nguyễn Minh Thành - MSSV: 25521710

## Task A: HAS Functions (SHA2, SHA3) using openssl and compile to `.exe`

Source code:

```c++
#include <openssl/evp.h>

#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

using MdCtx = unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;   

static string to_hex (const unsigned char *data, size_t len) {
    const string hex_char = "0123456789abcdef";
    string res;
    res.reserve(len * 2);

    for(size_t i = 0; i < len; ++i) {
        res.push_back(hex_char[data[i] >> 4]);
        res.push_back(hex_char[data[i] & 0x0f]);
    }

    return res;
}

static const EVP_MD* get_md (const string &algo) {
    const EVP_MD *md = EVP_get_digestbyname(algo.c_str());
    if (!md) throw runtime_error("Unknown message digest algorithm: " + algo);
    return md;
}

string hash_bytes (const string &algo, const string &data) {
    const EVP_MD *md = get_md(algo);
    MdCtx ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);

    if (!ctx) throw runtime_error("FAILED !");

    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;

    if (EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 || EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1 || EVP_DigestFinal_ex(ctx.get(), out, &out_len) != 1)
        throw runtime_error("Digest computation failed");

    return to_hex(out, out_len);
}

string hash_file (const string &algo, const string &path) {
    const EVP_MD* md = get_md(algo);
    ifstream file(path, ios::binary);
    if (!file) throw runtime_error("Cannot open file: " + path);

    MdCtx ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1) throw runtime_error("Digest init failed");

    vector<char> buf(64 * 1024);
    while (file.read(buf.data(), buf.size()) || file.gcount() > 0) {
        if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<size_t>(file.gcount())) != 1)
            throw runtime_error("Digest update failed");
    }

    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), out, &out_len) != 1)
        throw runtime_error("Digest final failed");
    return to_hex(out, out_len);
}

int main() {
    const vector<string> algos = {
        "SHA224", "SHA256", "SHA384", "SHA512",
        "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"
    };
    const int RUN_ALL = static_cast<int>(algos.size()) + 1; // 9

    try {
        // 1. Mode choice (1: Text input, 2: File input)
        int mode = 0;
        cout << "=== INPUT OPTION ===\n";
        cout << "1. Text (UTF-8)\n";
        cout << "2. File\n";
        cout << "Choose (1-2): ";
        cin >> mode;

        if (mode != 1 && mode != 2) {
            cerr << "Invalid input option!\n";
            return 1;
        }

        // 2. Algo Choice
        int algo_choice = 0;
        cout << "\n=== CHOOSE ALGORITHM ===\n";
        for (size_t i = 0; i < algos.size(); ++i) {
            cout << (i + 1) << ". " << algos[i] << "\n";
        }
        cout << RUN_ALL << ". Run all\n";
        cout << "Choose (1-" << RUN_ALL << "): ";
        cin >> algo_choice;

        if (algo_choice < 1 || algo_choice > RUN_ALL) {
            cerr << "Invalid algorithm choice!\n";
            return 1;
        }

        cin.ignore();

        // 3. Data input
        string input;
        if (mode == 1) {
            cout << "\nEnter text (UTF-8): ";
            getline(cin, input);
        } else {
            cout << "\nEnter file path: ";
            getline(cin, input);
        }

        // 4. Compute & print
        cout << "\n=== RESULT ===\n";
        if (algo_choice == RUN_ALL) {
            for (const auto& algo : algos) {
                string res = (mode == 1) ? hash_bytes(algo, input) : hash_file(algo, input);
                cout << left << setw(9) << algo << ": " << res << "\n";
            }
        } else {
            const string& algo = algos[algo_choice - 1];
            string res = (mode == 1) ? hash_bytes(algo, input) : hash_file(algo, input);
            cout << left << setw(9) << algo << ": " << res << "\n";
        }

    } catch (const exception& e) {
        cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
```

Compile and run result:

![alt text](image.png)

![alt text](image-1.png)