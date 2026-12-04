Build/run hasclash for window
1.  clone hashclash from github
git clone https://github.com/cr-marcstevens/hashclash

2. Copile makefile into hashclash and cpc_window.sh and generic_ipc_windows.sh in hashclash\scripts
3. Install boots foe mingw64
Install pacman -S mingw-w64-x86_64-boost
4. Complier (run cmd in hashclash)
make CXX=g++
5. Using tool
MD5 collision
C:\msys64\usr\bin\bash.exe scripts/generic_ipc_windows.sh <path to prefix.bin>
C:\msys64\usr\bin\bash.exe scripts/cpc_window.sh <path prefix file1.bin> <path prefix file2.bin>


