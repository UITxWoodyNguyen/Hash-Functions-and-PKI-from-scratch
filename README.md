# NT219 Lab 05 - nt_hash

This project builds:

- `nt_hash`: shared library (`nt_hash.dll` or `libnt_hash.so`)
- `hashcli`: command-line executable

The CMake presets separate build files by platform and compiler.

| Preset | Build directory |
|---|---|
| `mingw` | `build_windows_mingw` |
| `msvc` | `build_windows_msvc` |
| `linux-gcc` | `build_linux_gcc` |
| `linux-clang` | `build_linux_clang` |

Shared-library and executable outputs are placed in the preset's `bin` directory.

## 1. Prerequisites

### Windows - MSYS2/MinGW

Install MSYS2 UCRT64 and OpenSSL.

```powershell
pacman -S mingw-w64-ucrt-x86_64-gcc
pacman -S mingw-w64-ucrt-x86_64-cmake
pacman -S mingw-w64-ucrt-x86_64-ninja
pacman -S mingw-w64-ucrt-x86_64-openssl
```

This project also supports the existing MinGW OpenSSL location:

```text
D:/UIT/NT219/libs/openssl/gcc
```

Run CMake commands from PowerShell or VS Code using the MSYS2 UCRT64 environment.

### Windows - Visual Studio/MSVC

Install:

- Visual Studio 2026 or Visual Studio Build Tools
- Desktop development with C++
- CMake
- A separate x64 OpenSSL SDK compiled for MSVC

This project is configured to use:

```text
D:/UIT/NT219/libs/openssl/msvc
```

That directory must contain `include/`, `lib/libssl.lib`, and `lib/libcrypto.lib`.

To use another SDK path, set `OPENSSL_ROOT_DIR` when configuring:

```powershell
cmake --preset msvc -DOPENSSL_ROOT_DIR="C:\path\to\openssl-msvc"
```

### Ubuntu/Debian

```bash
sudo apt update
sudo apt install build-essential cmake libssl-dev
```

Optional Clang installation:

```bash
sudo apt install clang
```

Python is required only for later Python wrapper tasks:

```bash
python3 --version
```

## 2. Configure and build

List available CMake presets:

```bash
cmake --list-presets
```

### Windows - MSYS2/MinGW

```powershell
cmake --preset mingw
cmake --build --preset mingw --parallel
```

Output:

```text
build_windows_mingw/bin/hashcli.exe
build_windows_mingw/bin/libnt_hash.dll
build_windows_mingw/lib/libnt_hash.dll.a
```

### Windows - Visual Studio/MSVC

Open `x64 Native Tools Command Prompt for VS 2026`, or run from PowerShell with the Visual Studio environment loaded.

Configure and build:

```powershell
cmake --preset msvc
cmake --build --preset msvc --config Release --parallel
```

Output:

```text
build_windows_msvc/bin/Release/hashcli.exe
build_windows_msvc/bin/Release/nt_hash.dll
build_windows_msvc/lib/Release/nt_hash.lib
```

MSVC output paths can include the `Release` configuration subdirectory.

### Ubuntu/Debian - GCC

```bash
cmake --preset linux-gcc
cmake --build --preset linux-gcc --parallel
```

Output:

```text
build_linux_gcc/bin/hashcli
build_linux_gcc/bin/libnt_hash.so
```

### Ubuntu/Debian - Clang

```bash
cmake --preset linux-clang
cmake --build --preset linux-clang --parallel
```

Output:

```text
build_linux_clang/bin/hashcli
build_linux_clang/bin/libnt_hash.so
```

## 3. Build with VS Code

Open the Lab 05 folder in VS Code and run `Terminal > Run Build Task`.

The workspace tasks support:

- MinGW
- MSVC
- Ubuntu GCC through WSL
- Ubuntu Clang through WSL

## 4. Run the CLI

### Windows

```powershell
.\build_windows_mingw\bin\hashcli.exe
```

For MSVC:

```powershell
.\build_windows_msvc\bin\Release\hashcli.exe
```

### Linux

GCC build:

```bash
./build_linux_gcc/bin/hashcli
```

Clang build:

```bash
./build_linux_clang/bin/hashcli
```

## 5. Clean a build

To remove one generated build tree:

```powershell
Remove-Item -Recurse -Force .\build_windows_mingw
```

On Linux:

```bash
rm -rf build_linux_gcc
```

Do not recursively remove the project directory or `build/` if it contains files you want to keep.
