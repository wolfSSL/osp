`wolfProvider/curl/curl-8_4_0-wolfprov.patch` and
`wolfProvider/curl/curl-7_88_1-wolfprov.patch` add support for testing the
respective curl versions with wolfProvider. Both patches disable test 1560
(`[URL API]` libtest) — a non-crypto IDN-related test that fails under the
wolfProvider test-deps container regardless of IDN dependencies installed.

These patches must be applied to the curl source tree (e.g. `patch -p1`)
before running `make test-ci`. If they are not applied, test 1560 will
appear as an unexpected failure in normal-mode runs.

`wolfProvider/curl/curl-8_4_0-wolfprov-fips.patch` is the FIPS patch for
`curl-8_4_0`, for wolfCrypt FIPS v5.2.4 and v7. It includes the test 1560
change and:

- `lib/md5.c`: MD5 goes through `EVP_Digest*` in place of `MD5_*`, which
  skips the provider. `lib/hmac.c` and `lib/vauth/digest.c` treat a hash
  that fails to start as an error.
- `configure.ac`, `lib/curl_setup.h`: NTLM (MD4, DES) and SMB, which logs
  in with NTLM, are not built with OpenSSL.
- `tests/runtests.pl`: the `crypto` feature no longer comes from NTLM, so
  the Digest tests still run.
- 42 HTTP Digest tests move from MD5 to SHA-256, each expected response
  recomputed from the test's own inputs: 64 65 72 88 153 154 167 168 206
  245 246 258 259 273 335 388 540 551 552 565 579 1001 1002 1030 1060 1061
  1071 1072 1079 1095 1229 1284 1285 1286 1412 1418 1437 1568 2024 2026
  2027 2076.
- `tests/data/DISABLED`: 821 867 891 905 (CRAM-MD5) and 864 (APOP). MD5 is
  the mechanism, so there is nothing to move them to.

The runner skips the NTLM tests and 1451 (SMB) itself. With the patch
`libcurl` imports no `MD5_*`, `MD4_*` or `DES_*` function.
