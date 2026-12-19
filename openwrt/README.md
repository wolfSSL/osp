# OpenWrt with wolfSSL

Patches that let OpenWrt use wolfSSL instead of mbedTLS for everything in
the default image, with a smaller flash footprint, lower RAM use and faster
TLS handshakes than the stock mbedTLS build.

With the patches applied, one build option, `USE_WOLFSSL`, switches the
default packages to wolfSSL:

| Default package | Stock | With `USE_WOLFSSL` |
|---|---|---|
| HTTPS for uclient-fetch, uhttpd/LuCI | `libustream-mbedtls` | `libustream-wolfssl` (new native backend) |
| Wi-Fi (WPA2, WPA3-SAE, OWE, 802.11r/w) | `wpad-basic-mbedtls` | `wpad-basic-wolfssl` |
| Package manager | `apk-mbedtls` | `apk-wolfssl` (new crypto backend) |
| LuCI HTTPS certificate generation | `px5g-mbedtls` | `px5g-wolfssl` |
| TLS library | mbedTLS 3.6 | wolfSSL, minimal build (`WOLFSSL_MINIMAL`) |

These are kept here until they are upstreamed to OpenWrt, ustream-ssl,
apk-tools, hostap and LuCI.

## Base versions

| Component | Version |
|---|---|
| OpenWrt | `main` at `6b7ea6896a` (r37757, "iproute2: update to 7.3.0") |
| LuCI feed | `4bfd110` |
| packages feed | `f9faf3fc28` |
| wolfSSL | 5.9.4, as packaged by OpenWrt |
| ustream-ssl | `99f1c0d` (OpenWrt pin) |
| apk-tools | 3.0.5, `b5a31c0` (OpenWrt pin) |
| hostapd | 2026.08.07 `831364bf` (OpenWrt pin) |

## Patches

`patches/` applies to the OpenWrt tree, in order:

| Patch | Change |
|---|---|
| 0001 | wolfssl: clear the install dir, so an option change no longer ships the old ABI-suffixed library as well (a bug in stock OpenWrt) |
| 0002 | wolfssl: opt-in `WOLFSSL_MINIMAL` (only the features selected packages need), plus `WOLFSSL_LOW_RESOURCE` and `WOLFSSL_HAS_ERRORSTRINGS`; stock build unchanged with it off |
| 0003 | hostapd: basic variants select only the WPA primitives; patch guarding MD4/DH in `crypto_wolfssl.c` |
| 0004 | px5g-wolfssl: select certificate/key generation and SAN support |
| 0005 | ustream-ssl: native wolfSSL backend (no OpenSSL compatibility layer), as a package patch |
| 0006 | apk: wolfSSL crypto backend and `apk-wolfssl` variant, as a package patch |
| 0007 | build: `USE_WOLFSSL` global option |
| 0008 | wolfssl: choice of ECC code, wolfSSL's fast SP code for P-256 by default (its ARM64 assembly on aarch64); wolfSSL patches so generic P-384 keeps its speed and hostapd's SAE uses the SP code |
| 0009 | ustream-ssl: backport of the fix for sending the queued request to a peer rejected for its host name (GHSA-w2jm-pvcf-5gwp), as carried by OpenWrt 25.12; drop it when moving to an OpenWrt with ustream-ssl `56be6cb` or later |

`luci/` applies to the LuCI feed: adds `luci-ssl-wolfssl` and makes
`luci-ssl` follow `USE_WOLFSSL`.

`packages/` applies to the packages feed. These packages are not in the
default image, but built with wolfSSL they accept any TLS certificate, do not
use TLS at all, or do not start (see
[Certificate checks in feed packages](#certificate-checks-in-feed-packages)):

| Patch | Change |
|---|---|
| 0001 | rtty: update from 9.1.0 to 9.2.1 |
| 0002 | lua-eco: update from 4.1.4 to 4.2.0 |
| 0003 | wifidog: use TLS for the auth server again, and check its certificate |
| 0004 | coova-chilli: fix the configure option, so choosing wolfSSL no longer builds it without TLS |
| 0005 | lighttpd: accept more than one client CA |

The patches have no `Signed-off-by:`; add your own (`git am -s`) before
submitting anything upstream.

## Applying and building

```
git clone https://git.openwrt.org/openwrt/openwrt.git
cd openwrt
git checkout 6b7ea6896a
git am /path/to/osp/openwrt/patches/*.patch
sed -e '/^src-git luci /s/$/^4bfd1102236f7f737da4257ca7f6e56146fc80f6/' \
    -e '/^src-git packages /s/$/^f9faf3fc2826ee55616ddffa59ecc170561d25a4/' \
    feeds.conf.default > feeds.conf
./scripts/feeds update -a
git -C feeds/luci apply /path/to/osp/openwrt/luci/*.patch
git -C feeds/packages apply /path/to/osp/openwrt/packages/*.patch
./scripts/feeds install -a
```

Then select the target as usual and enable *Global build settings > Use
wolfSSL instead of mbedTLS for the default packages*, or add to `.config`:

```
CONFIG_USE_WOLFSSL=y
CONFIG_PACKAGE_luci-ssl=y
```

`USE_WOLFSSL` implies `WOLFSSL_MINIMAL`. Turn that off if you add packages
that expect the full-featured wolfSSL library (most feed packages that use
wolfSSL do not select the features they need yet). rtty is one of them: it
uses `SSL_set_mode()`, which wolfSSL only has with `OPENSSL_ALL`. curl,
lighttpd, coova-chilli, libuhttpd, libuwsc and strongSwan's wolfssl plugin do
not build with the minimal library either; wifidog does.

In an existing build tree, remove `tmp/` after applying the patches: OpenWrt
does not regenerate its Kconfig when `scripts/target-metadata.pl` changes.

## Results

Same packages and features as stock (default packages + LuCI over HTTPS).
Squashfs root size in bytes, wolfSSL with generic ECC code
(`WOLFSSL_ECC_GENERIC`):

| Target | mbedTLS | wolfSSL | Difference |
|---|---:|---:|---:|
| QEMU malta/be (MIPS 24Kc) | 4,673,852 | 4,653,176 | -20,676 |
| GL.iNet GL-AR300M16 (ath79/generic) | 4,375,752 | 4,356,372 | -19,380 |
| TP-Link TL-WR902AC v1 (ath79/tiny, 8 MB) | 4,619,736 | 4,602,892 | -16,844 |

With the default fast P-256 code (patch 0008) the wolfSSL images are
slightly larger than stock but use the same flash erase blocks, so the
space left for settings and packages is unchanged:

| Target | mbedTLS | wolfSSL, fast P-256 | Difference |
|---|---:|---:|---:|
| GL.iNet GL-AR300M16 | 4,375,752 | 4,385,920 | +10,168 |
| TP-Link TL-WR902AC v1 (8 MB) | 4,619,736 | 4,632,692 | +12,956 |

TLS library: mbedTLS 639,300 bytes (234,820 xz); wolfSSL minimal 642,928
bytes (240,164 xz) with fast P-256, 597,656 bytes (210,668 xz) with generic
ECC. The stock wolfSSL package config is 1,429,756 bytes.

These results predate IP address SAN support in the minimal library, which
adds about 4 KB (0.7 KB xz).

RAM, measured with an LD_PRELOAD heap tracker (same numbers in QEMU and on
the GL-AR300M16):

| Scenario | mbedTLS | wolfSSL |
|---|---:|---:|
| `uclient-fetch` HTTPS GET, peak heap | 439,564 | 244,164 |
| `uclient-fetch`, allocations | 8,136 | 598 |
| uhttpd, 20 HTTPS requests, peak heap | 131,572 | 97,673 (87,428 with fast P-256) |
| uhttpd, allocations | 140,510 | 1,515 (1,395) |
| `apk update`, peak heap (mostly index parsing) | 8,713,161 | 8,727,468 |

TLS 1.3 handshake to uhttpd (EC P-256 certificate) on the GL-AR300M16
(650 MHz MIPS 24Kc), median of 20:

| Key exchange | mbedTLS | wolfSSL, generic ECC | wolfSSL, fast P-256 |
|---|---:|---:|---:|
| X25519 (default) | 74.5 ms | 53.3 ms | 15.7 ms |
| P-256 | 63.0 ms | 130.8 ms | 20.8 ms |

With WAN connected and the images measured from a clean boot, wolfSSL
leaves 250-430 kB more memory available at idle.

WPA3 on the GL-AR300M16's CPU (hostapd and wpa_supplicant from the image
over mac80211_hwsim; median of 10 connections, and hostapd CPU time per
connection):

| | mbedTLS | wolfSSL, generic ECC | wolfSSL, fast P-256 |
|---|---:|---:|---:|
| SAE P-256 | 290 ms, 142 ms CPU | 363 ms, 185 ms CPU | 162 ms, 52 ms CPU |
| SAE P-256, hunting-and-pecking | 390 ms, 241 ms CPU | 489 ms, 301 ms CPU | 314 ms, 202 ms CPU |
| OWE P-256 | 173 ms, 64 ms CPU | 272 ms, 111 ms CPU | 120 ms, 36 ms CPU |
| WPA2-PSK | 87 ms, 21 ms CPU | 88 ms, 22 ms CPU | 90 ms, 22 ms CPU |

Crypto speed on the GL-AR300M16 (each library's benchmark program, ms per
operation or MiB/s):

| Operation | mbedTLS | wolfSSL, generic ECC | wolfSSL, fast P-256 |
|---|---:|---:|---:|
| X25519 shared secret | 26.0 ms | 2.4 ms | 2.4 ms |
| P-256 ECDSA sign | 13.3 ms | 41.8 ms | 4.5 ms |
| P-256 ECDSA verify | 43.9 ms | 28.0 ms | 7.3 ms |
| P-256 ECDH shared secret | 28.7 ms | 41.2 ms | 6.5 ms |
| P-384 ECDSA sign | 26.2 ms | 113 ms | 113 ms |
| P-384 ECDSA verify | 94.8 ms | 74.5 ms | 73.0 ms |
| RSA-2048 verify (public) | 9.8 ms | 5.7 ms | 5.7 ms |
| RSA-2048 sign (private) | 862 ms | 313 ms | 313 ms |
| AES-128-GCM | 1.36 MiB/s | 3.45 MiB/s | 3.45 MiB/s |
| ChaCha20-Poly1305 | 14.64 MiB/s | 13.58 MiB/s | 13.58 MiB/s |
| SHA-256 | 12.13 MiB/s | 11.79 MiB/s | 11.79 MiB/s |

`WOLFSSL_ECC_SP_ALL` also makes P-384 and P-521 fast (P-384 sign 11.7 ms,
verify 18.9 ms; P-521 sign 59.6 ms, verify 97.0 ms) for 81 KB more
compressed library than fast P-256.

## Testing done

In QEMU (malta/be, 128 and 64 MB) and on a GL-AR300M16:
- HTTPS client: valid RSA/ECDSA/TLS 1.2-only/wildcard/SNI sites accepted;
  wrong host name, self-signed, expired and untrusted-root certificates
  rejected (and accepted with `--no-check-certificate`); 14 MB download.
- uhttpd/LuCI over TLS 1.3 and 1.2 with EC (px5g) and RSA certificates.
- HTTPS client against a local server that records what it receives (QEMU,
  TLS 1.2 and 1.3): nothing is sent to a server with a certificate for
  another name, whether the handshake completes at once, late, or stalls
  after the certificate; IPv4 and IPv6 addresses match only an IP SAN.
- ustream-ssl server that requires client certificates: missing and
  untrusted ones are rejected (QEMU).
- apk: `apk update` and `apk add` from the official snapshot feeds; a
  tampered index is rejected; RSA-2048, RSA-4096 and ECDSA P-384 signed
  indexes verify, with key ids matching the OpenSSL backend.
- Wi-Fi: WPA2-PSK, WPA3-SAE and OWE association on mac80211_hwsim; access
  point bring-up for all three on the GL-AR300M16; 802.11r FT-PSK and FT-SAE roaming between two APs on
  mac80211_hwsim, identical to mbedTLS. A real client (iPad) joined
  WPA2-PSK, WPA3-SAE and OWE networks on the GL-AR300M16 and loaded LuCI
  over HTTPS. With fast P-256: SAE and OWE on
  P-256, P-384 and P-521 against the mbedTLS build's hostapd and
  wpa_supplicant in both directions, including SAE hunting-and-pecking
  only and hash-to-element only (22/22).
- wolfCrypt's own test suite passes on the GL-AR300M16 with generic,
  fast P-256 and fast all-curves ECC.
- Soak test on the GL-AR300M16: 15,000 HTTPS connections to uhttpd (four
  at a time), 600 HTTPS downloads and 15 `apk update` runs, with no
  failures and a constant uhttpd heap; under that concurrent load uhttpd's
  peak heap was 131,564 bytes with wolfSSL and 327,185 with mbedTLS.
  With fast P-256: 5,000 connections, 200 downloads and 5 `apk update`,
  no failures, constant heap, peak 120,256 bytes.
- `USE_WOLFSSL` images match a hand-configured wolfSSL build; with the
  option off the package selection is identical to stock; per-device root
  filesystem builds use the wolfSSL variants.
- rtty and lua-eco on wolfSSL (QEMU, full-featured library, TLS 1.2 and
  1.3): wrong-name, wrong-address, untrusted, expired and self-signed
  certificates are rejected before anything is sent.
- wifidog with patch 0003 (QEMU, full and minimal library, TLS 1.2 and 1.3):
  the same, with the packages built here.
- Native builds on Linux, with OpenSSL as the control: curl (the same
  certificates), lighttpd (client certificates), coova-chilli with patch 0004
  (HTTPS login page) and wpa_supplicant (EAP-PEAP and EAP-TTLS: CA, domain,
  subject alternative name and certificate hash checks). All bad certificates
  are rejected.

## Certificate checks in feed packages

rtty up to 9.1.0 and lua-eco up to 4.1.4 connect with `SSL_VERIFY_NONE` and
then ask `SSL_get_verify_result()` whether the certificate was good. OpenSSL
still verifies the chain in that mode and reports the error. wolfSSL skips
the verification and returns `X509_V_OK`, so built with wolfSSL they accept
any certificate, and rtty sends its login token to whoever answers. With
OpenSSL they only miss a wrong host name.

| Version | In OpenWrt | Built with wolfSSL |
|---|---|---|
| rtty 8.1.5, 9.0.4, 9.1.0 | 24.10, 25.12, this base | accepts any certificate |
| rtty 9.2.1 | `packages/` 0001 | rejects bad certificates |
| lua-eco 3.14.0, 4.1.4 | 25.12, this base | accepts any certificate |
| lua-eco 4.2.0 | `packages/` 0002 | rejects bad certificates |

- The patches are for this base only; the release branches need their own.
- rtty 9.2.1 also verifies the HTTPS devices it proxies to on the LAN. With
  OpenSSL and wolfSSL, one with a self-signed certificate is only reachable
  with the `insecure` option, which turns off the check of the rtty server
  too.

The other packages with a wolfSSL option (all in the packages feed):

| Package | Built with wolfSSL |
|---|---|
| wifidog-tls 1.3.0 | sends everything for the auth server in plain HTTP, whatever `SSLAvailable` says; fixed by `packages/` 0003 |
| coova-chilli 1.8 | built without any TLS; fixed by `packages/` 0004 |
| lighttpd 1.4.85 | checks client certificates, but does not start if `ssl.verifyclient.ca-file` holds more than one CA; fixed by `packages/` 0005 |
| curl 8.23.0 | rejects bad certificates |
| libuwsc 3.3.5 | accepts any certificate, with every TLS library; not patched, dropped from the feed in January 2026 |
| libuhttpd 3.14.2 | server only, never asks for a client certificate |
| strongswan-mod-wolfssl | crypto only, strongSwan checks certificates itself (not tested) |
| cache-domains-wolfssl | uses ustream-ssl |
| openvpn-wolfssl | marked `@BROKEN`, cannot be selected |

transmission, python3-curl, php8-pecl-http and uacme leave TLS to libcurl (not
tested).

- wifidog has the same patches, so the same problem, in 24.10 and 25.12. They
  have coova-chilli 1.6 and 1.7, which still use the old option name.
- wifidog also relied on wolfSSL verifying by default. The full-featured
  library does not (see [Notes for upstream](#notes-for-upstream)), so
  restoring TLS alone would have left it accepting any certificate.
- lighttpd with wolfSSL forgets the client certificate when a session is
  resumed: `SSL_CLIENT_VERIFY` is then `NONE`. Applications that need it have
  to turn resumption off, with
  `ssl.openssl.ssl-conf-cmd = ("Options" => "-SessionTicket")`.
- `curl -k` with wolfSSL always reports 0 (verified) as `ssl_verify_result`.

## Known limitations

- No independent security review of the new ustream-ssl and apk backends
  yet.
- ustream-ssl native backend: no client session resumption (the mbedTLS
  backend caches one session per context).
- ustream-ssl native backend: a server with `require_validation` set rejects
  clients that send no certificate; the other backends accept them and leave
  `valid_cert` unset.
- Devices with `uencrypt` in their default packages get the OpenSSL
  compatibility layer, which makes the library about 120 KB (xz) larger.
- EAP over TLS 1.3, which wpa_supplicant leaves off by default, fails with
  wolfSSL after the handshake ("Failed to decrypt Phase 2 data").
- `WOLFSSL_LOW_RESOURCE` makes TLS handshakes about 5x slower on MIPS
  (likely `CURVE25519_SMALL`); not recommended as is.
- 802.11r only tested in QEMU (needs two APs for a real client).
- With the default fast P-256 code, P-384 and P-521 signing and key
  agreement remain 3x to 7x slower than mbedTLS, and so are WPA3-SAE and
  OWE with groups 20 and 21 (P-256 is the default and mandatory group).
  `WOLFSSL_ECC_SP_ALL` fixes that for 81 KB more compressed library.
- ImageBuilder support is in place but has not been run.
- Licensing: apk-tools is GPL-2.0-only and wolfSSL is GPL-3.0-or-later;
  `apk-wolfssl` needs a licensing decision before distribution.

## Notes for upstream

- wolfSSL: `SSL_get_verify_result()` returns `X509_V_OK` after a handshake
  with `SSL_VERIFY_NONE`, whatever the certificate, where OpenSSL returns
  the error; the documentation says it means the certificate was verified.
  Not patched here; see
  [Certificate checks in feed packages](#certificate-checks-in-feed-packages).
- wolfSSL: options such as `--enable-stunnel` turn on
  `OPENSSL_COMPATIBLE_DEFAULTS`, after which a client that never calls
  `wolfSSL_CTX_set_verify()` verifies nothing, also through the native API.
- wolfSSL: `wolfSSL_check_domain_name()` fails for an IP address. A caller
  that ignores the result gets no name check.
- wolfSSL: with `--disable-dh` (and no `WOLFSSL_SP_4096` / FFDHE 4096+),
  `SP_INT_BITS` is 3072, so 4096-bit RSA CA signatures fail to verify;
  `OPENSSL_EXTRA` hides this. Patch 0002 passes `--with-max-rsa-bits=4096`.
- wolfSSL: MD5, PBKDF2 and compressed ECC keys are only enabled as side
  effects of other options; patch 0002 enables them explicitly for WPA.
- wolfSSL: `wolfSSL_CTX_set_quiet_shutdown()` is declared without a guard
  but only built with the compatibility layer.
- wolfSSL: with sp-math-all, `wc_ecc_mulmod()` never uses the SP code, so
  hostapd's SAE did not benefit from it; and `sp_int.c` drops its fixed
  size ECC multiply/square routines whenever any SP ECC code is built,
  slowing the generic code for other curves. Patch 0008 carries fixes
  (wolfSSL package patches 110 and 111), merged after 5.9.4 in
  wolfSSL/wolfssl#11911 (sp_int) and wolfSSL/wolfssl#11912
  (`wc_ecc_mulmod()`); drop them when updating to a release with both.
- wolfSSL: configure only turns its SP assembly on by itself (aarch64,
  x86_64) with `--enable-sp-math`; with the default `sp-math-all` the SP
  code is compiled from C. Patch 0008 passes `--enable-sp-asm` on aarch64
  with a fast ECC option: on a Raspberry Pi 5, P-256 signing goes from
  0.18 to 0.063 ms and verification from 0.41 to 0.17 ms (OpenSSL 0.057
  and 0.19 ms), for 133,976 bytes more library (xz).
- wolfSSL: `WOLFSSL_SP_SMALL` also selects the small code in the general
  big-number library, so the small SP ECC build makes RSA and generic ECC
  slower; on MIPS32 the small SP P-256 code verifies slower than the
  generic code.
- OpenWrt: the default firewall limits new TCP connections to 25/s
  (`syn_flood`), which a client making four parallel HTTPS connections
  to uhttpd now exceeds; excess SYNs are dropped and retransmitted.
- OpenWrt: the libwolfssl ABI suffix only hashes Kconfig options, so a
  configure-argument change that alters struct layouts does not force
  consumers (hostapd) to rebuild.
- OpenWrt: per-device root filesystems run all of a device's removals as one
  `apk del` and ignore failure; one package that is not installed (for
  example `-iwinfo` on the Hak5 LAN Turtle) cancels all of them. Not related
  to wolfSSL.
- ustream-ssl: once the native backend is merged, `ustream-io-wolfssl.c` and
  the wolfSSL branches in `ustream-openssl.[ch]` can be removed.
