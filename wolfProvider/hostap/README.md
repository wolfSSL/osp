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
  16-character passphrase and an 18-character SSID. WPA2-PSK runs PBKDF2 with
  the passphrase as password and the SSID as salt: FIPS v5.2.4 refuses a
  password under 14 bytes and the v7 module refuses a salt under 16 bytes.
  The same limits apply to any network whose key comes from a passphrase;
- with `CONFIG_TLS=openssl`, gives an SAE salt under 14 bytes to HKDF-Extract
  (`EVP_KDF` "HKDF") in place of HMAC: the two MAC addresses in
  hunting-and-pecking and a short SSID in hash-to-element. wolfCrypt FIPS
  refuses an HMAC key under 112 bits (14 bytes); the v7 module takes such a
  salt in HKDF-Extract and FIPS v5.2.4 does not, so on v5.2.4 SAE needs
  hash-to-element and an SSID of 14 or more characters;
- gives `sae_password_id_only` a 20-character SSID for that reason;
- takes `dh_file` out of the test RADIUS server configs (`auth_serv/as.conf`,
  `auth_serv/as2.conf`) and `test_ap_eap.py`. The v7 module has no DH, and
  hostapd does not start with a DH file it cannot load.
  `ap_wpa2_eap_ttls_dh_params_server` and `ap_wpa2_eap_fast_cipher_suites`
  test DH itself and pass on FIPS v5.2.4 only;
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
