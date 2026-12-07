`wolfProvider/hostap/hostap-hostap_2_11-wolfprov.patch` adds support for
testing hostap `hostap_2_11` with non-FIPS wolfProvider. It points the
legacy provider load in `src/crypto/crypto_openssl.c` at `libwolfprov` and
makes the `crda` call in `tests/hwsim/vm/inside.sh` non-fatal (`|| true`).

`wolfProvider/hostap/hostap-hostap_2_11-wolfprov-fips.patch` is the FIPS
variant, one patch for both wolfCrypt FIPS v5.2.4 and v7. It includes the
changes above and also:

- loads `libwolfprov` when hostapd and wpa_supplicant start;
- takes keys, nonces and other secret random values only from the module's
  DRBG through `crypto_get_random()` (`RAND_bytes`). Before, they came from
  the kernel's `getrandom()`, XORed with hostapd's own pool when that is
  built in. The hostapd and wpa_supplicant Makefiles define
  `CRYPTO_DRBG_RANDOM` for `CONFIG_TLS=openssl`, which switches
  `random_get_bytes()`; other crypto backends keep the old source. The DH
  private key in `crypto_dh_init()` and the DPP configurator backup key and
  PBKDF2 salt in `src/common/dpp_backup.c` use it too;
- makes the WPA2-Enterprise test helper use hostapd's own EAP server,
  because RADIUS needs MD5;
- gives `ap_wpa2_psk`, `ap_wpa2_ptk_rekey` and the cipher test helpers a
  16-character passphrase. FIPS v5.2.4 refuses PBKDF2 passwords under 14
  bytes, so the original 8 and 10-character passphrases fail there
  (`Error in pbkdf2_sha1()`);
- moves nine EAP-FAST tests to an inner method that is in the FIPS set;
- removes the six hwsim tests whose subject is an algorithm outside the
  FIPS set.

Converted tests. Each used MSCHAPv2 inside the tunnel, which needs MD4 and
DES, and most used anonymous provisioning, which runs MSCHAPv2 as well.
They now use GTC and authenticated provisioning, the way
`ap_wpa2_eap_fast_gtc_auth_prov` does, and still test what their names say:

| Test | Change besides `auth=GTC` and `fast_provisioning=2` |
|---|---|
| `ap_wpa2_eap_fast_pac_file`, `ap_wpa2_eap_fast_binary_pac`, `ap_wpa2_eap_fast_binary_pac_errors`, `ap_wpa2_eap_fast_pac_truncate`, `ap_wpa2_eap_fast_pac_refresh`, `ap_wpa2_eap_fast_pac_lifetime` | none |
| `ap_wpa2_eap_fast_text_pac_errors`, `ap_wpa2_eap_fast_server_oom` | a first connection stores a PAC. Anonymous provisioning ends in an EAP failure and a reconnect that loads the new PAC, and these tests relied on that reconnect. Authenticated provisioning connects at once. |
| `ap_wpa2_eap_fast_prov` | the anonymous provisioning step at the end is dropped |

Results with wolfProvider 1.2.2, replace-default:

| Tests | FIPS v5.2.4, OpenSSL 3.0.22 | FIPS v7, OpenSSL 3.5.5 |
|---|---|---|
| `ap_open`, `ap_wpa2_psk_disable_enable`, `sae_password_id_only`, `discovery` | pass | pass |
| `ap_wpa2_eap_tls`, `ap_wpa2_eap_psk`, `ap_wpa2_eap_ttls_eap_gtc`, `ap_wpa2_eap_peap_eap_tls`, `ap_wpa2_eap_peap_eap_gtc`, `ap_wpa2_eap_fast_gtc_auth_prov` | pass | pass |
| `ap_wpa2_psk`, `ap_wpa2_ptk_rekey`, `ap_wpa2_eap_fast_missing_pac_config` | pass | pass |
| the nine converted EAP-FAST tests | pass | pass |
| `ap_cipher_ccmp`, `ap_cipher_gcmp`, `ap_cipher_ccmp_256`, `ap_cipher_gcmp_256`, `ap_cipher_bip` | pass | pass |

With `WOLFPROV_FORCE_FAIL=1` hostapd and wpa_supplicant do not start on
either module, so no test runs.

With only `RAND_bytes` made to fail (an `LD_PRELOAD` shim), `ap_wpa2_psk`
and `ap_wpa2_gtk_rekey` fail with this patch and pass with the patch before
the DRBG change, which shows their keys and nonces come from the module.

The nine EAP-FAST tests are converted in the FIPS patch only. Unconverted
they also fail on non-FIPS wolfProvider, which has no MD4.

Removed tests. The algorithm is what each one tests, so there is nothing
to move it to. Each fails on both modules when it is put back:

| Test | Algorithm not in the FIPS set | Same feature on approved algorithms |
|---|---|---|
| `ap_cipher_tkip` | TKIP: RC4, HMAC-MD5 key MIC | `ap_cipher_ccmp`, `ap_cipher_gcmp` |
| `ap_wpa_ptk_rekey` | WPA1 with TKIP: RC4, HMAC-MD5 key MIC | `ap_wpa2_ptk_rekey` |
| `ap_wpa2_eap_ttls_mschapv2` | MSCHAPv2: MD4, DES | `ap_wpa2_eap_ttls_eap_gtc` |
| `ap_wpa2_eap_peap_eap_mschapv2` | MSCHAPv2: MD4, DES | `ap_wpa2_eap_peap_eap_gtc` |
| `ap_wpa2_eap_fast_mschapv2_unauth_prov` | MSCHAPv2: MD4, DES | `ap_wpa2_eap_fast_gtc_auth_prov` |
| `ap_wpa2_eap_ttls_eap_md5` | MD5 | `ap_wpa2_eap_ttls_eap_gtc` |

`wolfProvider/hostap/hostap-main-wolfprov.patch` is the equivalent non-FIPS
patch for hostap `main`. It points the default and legacy provider loads in
`src/crypto/crypto_openssl.c` and the `pkcs11` provider load in
`src/crypto/tls_openssl.c` at `libwolfprov`, and makes the same `crda` call
non-fatal.
