`wolfProvider/hostap/hostap-hostap_2_11-wolfprov.patch` adds support for
testing hostap `hostap_2_11` with non-FIPS wolfProvider. It points the
legacy provider load in `src/crypto/crypto_openssl.c` at `libwolfprov` and
makes the `crda` call in `tests/hwsim/vm/inside.sh` non-fatal (`|| true`).

`wolfProvider/hostap/hostap-hostap_2_11-wolfprov-fips.patch` is the FIPS
variant, for wolfCrypt FIPS v5.2.4 and v7. It includes the changes above
and:

- loads `libwolfprov` when hostapd and wpa_supplicant start;
- with `CONFIG_TLS=openssl`, takes keys, nonces, the DH private key and the
  DPP backup key and salt from the module DRBG (`crypto_get_random()`) in
  place of `getrandom()` and hostapd's own pool;
- runs the WPA2-Enterprise tests against hostapd's own EAP server, since
  RADIUS needs MD5;
- gives `ap_wpa2_psk`, `ap_wpa2_ptk_rekey` and the cipher tests a
  16-character passphrase, since FIPS v5.2.4 refuses PBKDF2 passwords under
  14 bytes;
- moves nine `ap_wpa2_eap_fast_*` tests (`pac_file`, `binary_pac`,
  `binary_pac_errors`, `text_pac_errors`, `pac_truncate`, `pac_refresh`,
  `pac_lifetime`, `server_oom`, `prov`) from MSCHAPv2 (MD4, DES) to GTC with
  authenticated provisioning; `prov` drops its anonymous provisioning step;
- removes six tests whose subject is an algorithm outside the FIPS set:
  `ap_cipher_tkip` and `ap_wpa_ptk_rekey` (TKIP), `ap_wpa2_eap_ttls_mschapv2`,
  `ap_wpa2_eap_peap_eap_mschapv2` and `ap_wpa2_eap_fast_mschapv2_unauth_prov`
  (MSCHAPv2), and `ap_wpa2_eap_ttls_eap_md5` (MD5).

`wolfProvider/hostap/hostap-main-wolfprov.patch` is the equivalent non-FIPS
patch for hostap `main`. It points the default and legacy provider loads in
`src/crypto/crypto_openssl.c` and the `pkcs11` provider load in
`src/crypto/tls_openssl.c` at `libwolfprov`, and makes the same `crda` call
non-fatal.
