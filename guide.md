# NT2205 / NT219 Lab 05 Guide
> Student: Nguyễn Minh Thành (`25521710`)  
> Domain: `nmtnt219lab.wuaze.com`  
> Scope: Windows Apache 2.4 (`C:\Apache24`) + ZeroSSL HTTPS (Tasks D–E) and Ubuntu HashClash MD5/SHA-1 Collisions (Task C4)

---

## Part 1 — Create Digital Certificate (InfinityFree + ZeroSSL)

> Since you already registered `https://nmtnt219lab.wuaze.com/` and obtained your ZeroSSL certificate, skip to **Step 1.5** if you already have `certificate.crt`, `ca_bundle.crt`, and your private key (`server-ecdsa384.key` / `ec-private-key.pem`).

### 1.1 Register Account & Domain (InfinityFree)
- Sign in at `https://dash.infinityfree.com/accounts` and create a free subdomain (e.g., `nmtnt219lab.wuaze.com`).
- Inspect DNS & CAA records (ZeroSSL uses Sectigo, so parent `wuaze.com` CAA must allow `sectigo.com`):
  ```powershell
  nslookup -type=A nmtnt219lab.wuaze.com 1.1.1.1
  nslookup -type=CAA wuaze.com 1.1.1.1
  ```

### 1.2 Generate ECDSA P-384 Private Key & CSR Locally
> Use `C:\Apache24\bin\openssl.exe` (OpenSSL 3.5.9) so OpenSSL finds its default config cleanly. Never use ZeroSSL's browser auto-generate CSR option.

Check [pki/csr.cnf](file:///D:/UIT/NT219/Task-on-class/Lab-5/pki/csr.cnf):
```ini
[ req ]
prompt             = no
distinguished_name = dn
req_extensions     = v3_req

[ dn ]
CN = nmtnt219lab.wuaze.com

[ v3_req ]
subjectAltName   = DNS:nmtnt219lab.wuaze.com
keyUsage         = critical, digitalSignature
extendedKeyUsage = serverAuth
```

Generate key, CSR, and DER CSR in `Lab-5\pki\` (**CMD**):
```cmd
cd /d D:\UIT\NT219\Task-on-class\Lab-5\pki
C:\Apache24\bin\openssl.exe genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out server-ecdsa384.key
C:\Apache24\bin\openssl.exe req -new -key server-ecdsa384.key -config csr.cnf -sha384 -out server.csr
C:\Apache24\bin\openssl.exe req -in server.csr -noout -verify -subject
C:\Apache24\bin\openssl.exe req -in server.csr -outform DER -out server.der
```

### 1.3 Predict ZeroSSL CNAME Record Using `nt_hash`
```cmd
..\build_windows_msvc\bin\hashcli.exe MD5 -f server.der
..\build_windows_msvc\bin\hashcli.exe SHA256 -f server.der
```
Or via Python (`python\nt_hash.py`):
```cmd
py -3 -c "import sys; sys.path.insert(0,'../python'); import nt_hash; d=open('server.der','rb').read(); print('_' + nt_hash.digest('MD5',d).hex() + '.nmtnt219lab.wuaze.com'); s=nt_hash.digest('SHA256',d).hex(); print(f'{s[:32]}.{s[32:]}.sectigo.com')"
```

### 1.4 Order Certificate at ZeroSSL & Validate via CNAME
1. Sign in at `https://zerossl.com/` (`https://app.zerossl.com`), select **New Certificate** → enter `nmtnt219lab.wuaze.com` → **90-Day Certificate**.
2. Turn **Auto-Generate CSR OFF**, paste the entire `server.csr` (`-----BEGIN CERTIFICATE REQUEST-----` ... `-----END CERTIFICATE REQUEST-----`), select the **Free** plan.
3. Choose **DNS (CNAME)** validation and compare ZeroSSL's **Name** and **Point To** against your `hashcli.exe` prediction.
4. Add the CNAME record in InfinityFree: `https://dash.infinityfree.com/accounts` → **DNS Records** → **Manage** → **Add Record** → **CNAME** (record name is `_<your-32-hex-md5>` without `.nmtnt219lab.wuaze.com`, destination without trailing dot).
5. Verify DNS propagation before clicking **Verify Domain** in ZeroSSL (replace `<your-32-hex-md5>` with your actual 32-char MD5 string—do **not** include `<` or `>` because `<` is CMD input redirection):
   ```cmd
   nslookup -type=CNAME _<your-32-hex-md5>.nmtnt219lab.wuaze.com 1.1.1.1
   nslookup -type=CNAME _<your-32-hex-md5>.nmtnt219lab.wuaze.com 8.8.8.8
   ```
   Or auto-resolve from `server.der` in CMD:
   ```cmd
   for /f %m in ('..\build_windows_msvc\bin\hashcli.exe MD5 -f server.der') do nslookup -type=CNAME _%m.nmtnt219lab.wuaze.com 1.1.1.1
   ```
6. Download the issued certificate zip (**Default** server type) and place `certificate.crt` and `ca_bundle.crt` into `D:\UIT\NT219\Task-on-class\Lab-5\pki\`.

### 1.5 Build `fullchain.pem` & Verify Certificate (Task D7)
Create `fullchain.pem` in **CMD** (leaf certificate **first**, then CA bundle):
```cmd
cd /d D:\UIT\NT219\Task-on-class\Lab-5\pki
py -3 -c "open('fullchain.pem','wb').write(open('certificate.crt','rb').read().rstrip()+b'\n'+open('ca_bundle.crt','rb').read())"
```
*(Or in PowerShell: `Get-Content certificate.crt, ca_bundle.crt | Set-Content -Encoding ascii fullchain.pem`.)*

Verify key match, fields, hostname, and fingerprint (**CMD**):
```cmd
set OSSL=C:\Apache24\bin\openssl.exe
set H=..\build_windows_msvc\bin\hashcli.exe

%OSSL% x509 -in certificate.crt -noout -subject -issuer -dates -ext subjectAltName,keyUsage,extendedKeyUsage
%OSSL% crl2pkcs7 -nocrl -certfile ca_bundle.crt | %OSSL% pkcs7 -print_certs -noout

:: 1. Public key match (SPKI SHA-256)
%OSSL% x509 -in certificate.crt -noout -pubkey | %OSSL% pkey -pubin -outform DER -out cert-spki.der
%OSSL% pkey -in server-ecdsa384.key -pubout -outform DER -out key-spki.der
%H% SHA256 -f cert-spki.der
%H% SHA256 -f key-spki.der

:: 2. Verify chain & hostname (Windows OpenSSL needs an explicit CA bundle via -CAfile)
%OSSL% verify -CAfile "C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt" -untrusted ca_bundle.crt -purpose sslserver -verify_hostname nmtnt219lab.wuaze.com certificate.crt
%OSSL% x509 -in certificate.crt -noout -checkhost www.nmtnt219lab.wuaze.com

:: 3. Fingerprint via hashcli vs openssl
%OSSL% x509 -in certificate.crt -outform DER -out cert.der
%H% SHA256 -f cert.der
%OSSL% x509 -in certificate.crt -noout -fingerprint -sha256
```
Also look up `https://crt.sh/?q=nmtnt219lab.wuaze.com` and compare the logged precertificate SHA-256 with your leaf certificate fingerprint.

> **Note on ZeroSSL dashboard ("Different Certificate Installed"):** ZeroSSL probes `https://nmtnt219lab.wuaze.com/` over public DNS, which hits InfinityFree's servers (InfinityFree enforces its own system-wide cert and does not allow uploading custom certs). That warning is **expected**—your certificate is already issued and is verified locally on your Apache server in Parts 2–4.

---

## Part 2 — Setup Apache on Windows (`C:\Apache24`)

Your system already has **Apache 2.4.71 (Win64)** installed at `C:\Apache24` (built with **OpenSSL 3.5.9**).

### 2.1 Create `C:\Apache24\conf\ssl` and Copy Files
Run **CMD as Administrator**:
```cmd
mkdir C:\Apache24\conf\ssl
copy D:\UIT\NT219\Task-on-class\Lab-5\pki\certificate.crt C:\Apache24\conf\ssl\certificate.crt
copy D:\UIT\NT219\Task-on-class\Lab-5\pki\ca_bundle.crt C:\Apache24\conf\ssl\ca_bundle.crt
copy D:\UIT\NT219\Task-on-class\Lab-5\pki\fullchain.pem C:\Apache24\conf\ssl\fullchain.pem
copy D:\UIT\NT219\Task-on-class\Lab-5\pki\server-ecdsa384.key C:\Apache24\conf\ssl\ec-private-key.pem

:: Lock down private key permissions
icacls C:\Apache24\conf\ssl\ec-private-key.pem /inheritance:r /grant:r "Administrators:F" "SYSTEM:F"
```

### 2.2 Configure `C:\Apache24\conf\httpd.conf`
Open `C:\Apache24\conf\httpd.conf` as Administrator:

1. Right after `Define SRVROOT "c:/Apache24"`, add:
   ```apache
   Define ENABLE_TLS13 "Yes"
   ```
2. Set `ServerName`:
   ```apache
   ServerName 127.0.0.1
   ```
3. Uncomment the required modules:
   ```apache
   LoadModule ssl_module modules/mod_ssl.so
   LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
   LoadModule headers_module modules/mod_headers.so
   ```
4. At the bottom of `httpd.conf`, **comment out** the old Lab 4 include so port `443` does not conflict, and enable `httpd-ssl.conf`:
   ```apache
   Include conf/extra/httpd-ssl.conf
   #Include conf/extra/lab4-ssl.conf
   ```

### 2.3 Test Apache Basic Startup & Service Commands
> **Note:** If you already enabled `Include conf/extra/httpd-ssl.conf`, run **Part 3** before running `httpd.exe -t` (otherwise Apache complains that the default `C:/Apache24/conf/server.crt` on line 144 of `httpd-ssl.conf` does not exist). To test plain HTTP `http://localhost/` before configuring `httpd-ssl.conf`, comment out `Include conf/extra/httpd-ssl.conf` temporarily.

```cmd
:: Test syntax
C:\Apache24\bin\httpd.exe -t

:: Run in foreground (Ctrl+C to stop) and visit http://localhost/
C:\Apache24\bin\httpd.exe

:: Install & manage Windows service
C:\Apache24\bin\httpd.exe -k install
C:\Apache24\bin\httpd.exe -k start
C:\Apache24\bin\httpd.exe -k stop
C:\Apache24\bin\httpd.exe -k restart
C:\Apache24\bin\httpd.exe -k uninstall
C:\Apache24\bin\httpd.exe -V
C:\Apache24\bin\httpd.exe -h
```

### 2.4 Check OpenSSL Cryptographic Layer
```cmd
C:\Apache24\bin\openssl.exe version
C:\Apache24\bin\openssl.exe help
C:\Apache24\bin\openssl.exe enc -help
C:\Apache24\bin\openssl.exe enc -list
```

---

## Part 3 — Configure HTTPS (`C:\Apache24\conf\extra\httpd-ssl.conf`)

Edit `C:\Apache24\conf\extra\httpd-ssl.conf`.

### 3.1 TLS Policy (`<IfDefine ENABLE_TLS13>`, lines 52–53 & 79–80)
In `C:\Apache24\conf\extra\httpd-ssl.conf`, remove or comment out the default `SSLCipherSuite` / `SSLProxyCipherSuite` (lines 52–53) and `SSLProtocol` / `SSLProxyProtocol` (lines 79–80), and replace them with the Lab 05 TLS 1.3 policy (**TLS 1.3 only**, **256-bit AEADs only**, **X25519/X448 + pure ML-KEM** since Apache's OpenSSL is `3.5.9 ≥ 3.5`, no hybrid groups, and `ecdsa_secp384r1_sha384`):

```apache
<IfDefine ENABLE_TLS13>
  SSLProtocol           -all +TLSv1.3
  SSLCipherSuite        TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
  SSLOpenSSLConfCmd     Groups MLKEM1024:MLKEM768/X25519:X448
  SSLOpenSSLConfCmd     SignatureAlgorithms ecdsa_secp384r1_sha384
</IfDefine>

<IfDefine !ENABLE_TLS13>
  SSLProtocol           -all +TLSv1.2
  SSLCipherSuite        ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:!RC4:!LOW:!MD5:!aNULL:!eNULL:!3DES:!EXP:!PSK:!SRP:!DSS
  SSLProxyCipherSuite   ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:!RC4:!LOW:!MD5:!aNULL:!eNULL:!3DES:!EXP:!PSK:!SRP:!DSS
</IfDefine>
```
> **Why `TLSv1.3` only & no `TLS_AES_128_GCM_SHA256`?** Lab 05 Task E5 explicitly tests that **TLS 1.2 (`N1`)**, **128-bit `TLS_AES_128_GCM_SHA256` (`N2`)**, and **`P-256` (`N3`)** are refused by the server. (If `httpd -t` rejects `MLKEM1024`, change `Groups` to `X25519:X448`.)

### 3.2 VirtualHost for `nmtnt219lab.wuaze.com` (lines 121–166)
Inside the `<VirtualHost _default_:443>` block of `C:\Apache24\conf\extra\httpd-ssl.conf`, update these exact lines:

- **Line 125**: `ServerName nmtnt219lab.wuaze.com:443`
- **Below line 132 (`SSLEngine on`)**: add `Header always set Strict-Transport-Security "max-age=300"`
- **Line 144**: `SSLCertificateFile "${SRVROOT}/conf/ssl/fullchain.pem"`
- **Line 154**: `SSLCertificateKeyFile "${SRVROOT}/conf/ssl/ec-private-key.pem"`
- **Line 165** (uncomment): `SSLCertificateChainFile "${SRVROOT}/conf/ssl/ca_bundle.crt"`

*(Or replace the `<VirtualHost _default_:443>...</VirtualHost>` block cleanly with:)*

```apache
<VirtualHost *:443>
  DocumentRoot "${SRVROOT}/htdocs"
  ServerName nmtnt219lab.wuaze.com:443
  SSLEngine on
  Header always set Strict-Transport-Security "max-age=300"

  # fullchain.pem = certificate.crt + ca_bundle.crt (leaf first)
  SSLCertificateFile      "${SRVROOT}/conf/ssl/fullchain.pem"
  SSLCertificateKeyFile   "${SRVROOT}/conf/ssl/ec-private-key.pem"
  SSLCertificateChainFile "${SRVROOT}/conf/ssl/ca_bundle.crt"

  ErrorLog  "${SRVROOT}/logs/ssl_error.log"
  CustomLog "${SRVROOT}/logs/ssl_request.log" \
            "%t %h %{SSL_PROTOCOL}x %{SSL_CIPHER}x \"%r\" %b"

  <Directory "${SRVROOT}/htdocs">
    Options Indexes Includes FollowSymLinks
    AllowOverride AuthConfig Limit FileInfo
    Require all granted
  </Directory>
</VirtualHost>
```
> **Note:** `SSLCertificateChainFile` (or `fullchain.pem` in `SSLCertificateFile`) sends the ZeroSSL intermediate CA to clients. (`SSLCACertificateFile` is only for client-certificate authentication.)

---

## Part 4 — Verify Apache HTTPS, `hosts`, and Task E5 Evidence

### 4.1 Syntax Check & Hosts File
1. Check syntax:
   ```cmd
   C:\Apache24\bin\httpd.exe -t
   ```
   Expected output: `Syntax OK`

2. Edit `C:\Windows\System32\drivers\etc\hosts` (as Administrator) and add:
   ```text
   127.0.0.1    nmtnt219lab.wuaze.com
   ```
   Flush DNS cache:
   ```cmd
   ipconfig /flushdns
   ```

3. Restart Apache:
   ```cmd
   C:\Apache24\bin\httpd.exe -k restart -f C:\Apache24\conf\httpd.conf
   ```

### 4.2 Evidence: Positive & Negative Checks (Task E5)
Run in **CMD**:
```cmd
set D=nmtnt219lab.wuaze.com
set OSSL=C:\Apache24\bin\openssl.exe
set CA=C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt

:: Positive check (must exit 0: TLSv1.3, AES-256-GCM or ChaCha20, ecdsa_secp384r1_sha384, X25519/MLKEM, Verification: OK)
%OSSL% s_client -connect 127.0.0.1:443 -servername %D% -verify_hostname %D% -verify_return_error -CAfile "%CA%" -brief < NUL
C:\Apache24\bin\curl.exe -sSI https://%D%/
C:\Apache24\bin\curl.exe -sSI --resolve %D%:443:127.0.0.1 https://%D%/

:: Negative checks (N1-N4 must ALL fail with non-zero exit)
%OSSL% s_client -connect 127.0.0.1:443 -servername %D% -tls1_2 -CAfile "%CA%" -brief < NUL
%OSSL% s_client -connect 127.0.0.1:443 -servername %D% -ciphersuites TLS_AES_128_GCM_SHA256 -CAfile "%CA%" -brief < NUL
%OSSL% s_client -connect 127.0.0.1:443 -servername %D% -groups P-256 -CAfile "%CA%" -brief < NUL
%OSSL% s_client -connect 127.0.0.1:443 -servername %D% -verify_hostname www.%D% -verify_return_error -CAfile "%CA%" -brief < NUL
C:\Apache24\bin\curl.exe -sSI https://127.0.0.1/
```

### 4.3 Browser Verification
Open `https://nmtnt219lab.wuaze.com/` in Chrome or Firefox:
- Confirm valid padlock (no warning), issuer **ZeroSSL ECC Domain Secure Site CA**, and DevTools **Security** tab showing **TLS 1.3**, **X25519** (or ML-KEM), and **AES_256_GCM** / **CHACHA20_POLY1305**.
- If the browser still opens InfinityFree's page, temporarily disable **DNS-over-HTTPS / Use secure DNS** in browser settings so it respects `C:\Windows\System32\drivers\etc\hosts`.
- Remove the `127.0.0.1 nmtnt219lab.wuaze.com` line from `hosts` after submitting screenshots.

---

## Part 5 — MD5 & SHA-1 Collisions on Ubuntu with HashClash (Task C4)

Copy your `Lab-5` directory to Ubuntu (or access `/mnt/d/UIT/NT219/Task-on-class/Lab-5` from WSL2 Ubuntu).

### 5.1 Build `libnt_hash.so` and `hashcli` on Ubuntu
```bash
cd ~/lab05   # or /mnt/d/UIT/NT219/Task-on-class/Lab-5
sudo apt update && sudo apt install -y build-essential cmake libssl-dev python3 curl xxd
cmake --preset linux-gcc
cmake --build --preset linux-gcc --parallel
nm -D --defined-only build_linux_gcc/bin/libnt_hash.so | grep nt_
ldd build_linux_gcc/bin/hashcli | grep -E 'nt_hash|crypto'
```

### 5.2 MD5 Identical-Prefix Collision (`md5_fastcoll`)
Assuming HashClash is already built in `~/hashclash`:
```bash
mkdir -p md5 && cd md5
printf '%-63s\n' "NT2205 Lab 05 -- grade certificate -- MSSV 25521710" > prefix.txt
wc -c prefix.txt   # must be 64 bytes

time ~/hashclash/bin/md5_fastcoll -p prefix.txt -o col1.bin col2.bin

H=../build_linux_gcc/bin/hashcli
$H MD5 -f col1.bin ; $H MD5 -f col2.bin         # identical MD5
$H SHA256 -f col1.bin ; $H SHA256 -f col2.bin   # different SHA-256
cmp -l col1.bin col2.bin
xxd -s 64 col1.bin ; xxd -s 64 col2.bin
```

Turn the collision pair into PASS/FAIL twins using [python/make_twins.py](file:///D:/UIT/NT219/Task-on-class/Lab-5/python/make_twins.py) and [python/show.py](file:///D:/UIT/NT219/Task-on-class/Lab-5/python/show.py):
```bash
python3 ../python/make_twins.py col1.bin col2.bin
python3 ../python/show.py doc1.bin
python3 ../python/show.py doc2.bin

md5sum doc1.bin > MD5SUMS
sha256sum doc1.bin > SHA256SUMS
cp doc2.bin doc1.bin
md5sum -c MD5SUMS       # doc1.bin: OK (MD5 fooled)
sha256sum -c SHA256SUMS # doc1.bin: FAILED (SHA-256 catches swap)
```

### 5.3 Optional: MD5 Chosen-Prefix & Text Collisions
```bash
# Chosen-prefix (overnight, multi-core)
mkdir -p ../cpc && cd ../cpc
printf 'Grade certificate: Nguyen Minh Thanh, PASS\n' > a.txt
printf 'Grade certificate: Nguyen Minh Thanh, FAIL\n' > b.txt
nohup ~/hashclash/scripts/cpc.sh a.txt b.txt > cpc.log 2>&1 &

# Printable text collision
mkdir -p ../textcoll && cd ../textcoll
~/hashclash/scripts/textcoll.sh
```

### 5.4 SHA-1 Collision Verification (SHAttered)
```bash
mkdir -p ../sha1 && cd ../sha1
wget https://shattered.io/static/shattered-1.pdf https://shattered.io/static/shattered-2.pdf

H=../build_linux_gcc/bin/hashcli
$H SHA1 -f shattered-1.pdf ; $H SHA1 -f shattered-2.pdf     # both 38762cf7f55934b34d179ae6a4c80cadccbb7f0a
$H SHA256 -f shattered-1.pdf ; $H SHA256 -f shattered-2.pdf # different
cmp -l shattered-1.pdf shattered-2.pdf | wc -l

python3 ../python/make_twins.py shattered-1.pdf shattered-2.pdf
```
