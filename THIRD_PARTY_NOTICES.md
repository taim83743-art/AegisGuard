# Third-Party Open Source Notices

AegisGuard incorporates open-source malware scanning components and runtime configuration files distributed under the **GNU General Public License v2.0 (GPL-2.0)** and compatible open-source licenses.

The full text of the GPL-2.0 license is included in `LICENSE` at the root of this repository and bundled inside the application at `assets/legal/gpl_v2_license.txt`.

## Upstream Scanning Engine & Android Integration

- **ClamGuard** (`https://github.com/KEYTRON/ClamGuard`) — GPL-2.0
  - Provides the Android `arm64-v8a` compiled native runtime libraries, TLS/signing certificates (`clamav.crt`, `cert.pem`, `openssl.cnf`), scanning architecture (`ScanPlanner`, `ClamScanner`, `RuntimeAssetsManager`, `DatabaseUpdateRunner`, `QuarantineManager`), and build packaging approach.
- **ClamAV** (`https://github.com/Cisco-Talos/clamav`) by Cisco Talos — GPL-2.0
  - Core native signature-based malware detection and database update libraries (`libclamav.so`, `libclamscan_exec.so`, `libfreshclam.so`, `libfreshclam_exec.so`, `libclammspack.so`, `libclamunrar.so`, `libclamunrar_iface.so`).

## Supporting Native Runtime Libraries

Bundled in `app/src/main/jniLibs/arm64-v8a/` as required transitive dependencies of the scanning and database update runtime:
- `libssl.so` / `libcrypto.so` (OpenSSL — Apache-2.0)
- `libcurl.so` (curl — curl License)
- `libnghttp2.so`, `libnghttp3.so`, `libngtcp2.so`, `libngtcp2_crypto_ossl.so`, `libssh2.so`
- `libxml2.so`, `libiconv.so`, `libjson-c.so`, `libpcre2-8.so`, `libbz2.so`, `libz.so`
- `libicuuc.so`, `libicudata.so` (ICU — Unicode License)
- `libc++_shared.so`, `libandroid-support.so` (Android NDK / LLVM)

## Source Code Availability & Modifications

Modifications made in this integration:
- Replaced root-only process execution with direct non-root execution from `applicationInfo.nativeLibraryDir` (retaining optional root-assisted mode when explicitly enabled and available).
- Added streaming payload MD5 integrity verification and CVD header parsing (`ClamAV-VDB:`) before atomic database installation.
- Added proper engine User-Agent handling for legitimate mirror requests.
- Rebuilt the user interface in Jetpack Compose with Material 3, scoped-storage permission awareness, evidence-based threat classification, confirmation-gated quarantine/deletion, and official Android package uninstall confirmation.
- Removed unused legacy `.so` duplicates and versioned symlinks to reduce binary footprint while preserving full 16 KB page alignment (`0x4000`).

Corresponding source code for GPL-2.0 components is available from the upstream repositories linked above and from this repository.
