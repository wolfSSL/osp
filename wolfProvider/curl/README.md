`wolfProvider/curl/curl-8_4_0-wolfprov.patch` and
`wolfProvider/curl/curl-7_88_1-wolfprov.patch` add support for testing the
respective curl versions with wolfProvider. Both patches disable test 1560
(`[URL API]` libtest) — a non-crypto IDN-related test that fails under the
wolfProvider test-deps container regardless of IDN dependencies installed.

These patches must be applied to the curl source tree (e.g. `patch -p1`)
before running `make test-ci`. If they are not applied, test 1560 will
appear as an unexpected failure in normal-mode runs.

`wolfProvider/curl/curl-8_4_0-wolfprov-fips.patch` is the FIPS patch for
curl `curl-8_4_0`. It includes the test 1560 change above and makes curl
use only what the FIPS provider offers:

- `lib/md5.c`: MD5 goes through `EVP_Digest*` in place of `MD5_Init`,
  `MD5_Update` and `MD5_Final`, which do not go through the provider. An
  OpenSSL build no longer falls back to the MD5 code built into curl. If
  an update or the final step fails, the digest is all zeros, never the
  caller's unset buffer.
- `lib/hmac.c` and `lib/vauth/digest.c`: a hash that can not start is now
  an error. Before, HTTP Digest ignored the failure and sent a response
  built from an unset buffer.
- `lib/curl_setup.h` and `configure.ac`: NTLM is not built with OpenSSL.
  It needs MD4 and DES, through `DES_ecb_encrypt` and
  `DES_set_key_unchecked`. SMB goes with it, since it logs in with NTLM.
- `tests/runtests.pl`: the `crypto` test feature stays on for an OpenSSL
  build. The runner took it from NTLM, so without this change every
  Digest test is skipped, including the SHA-256 ones that work on FIPS.
- `tests/data/test*`: 42 HTTP Digest tests move from MD5 to SHA-256. The
  server's challenge names `algorithm=SHA-256` and the expected
  `Authorization` header carries the SHA-256 response. What each test
  checks (stale nonce, proxy, PUT, picking Digest with `--anyauth`, nonce
  count and so on) is unchanged.

With the patch `libcurl` imports no `MD5_*`, `MD4_*` or `DES_*` function.
The `ENGINE_*` imports that remain are only reached on request (`--engine`,
`CURLOPT_SSLENGINE`, a key of type `ENG` or a `pkcs11:` name). Build with
`CPPFLAGS=-DOPENSSL_NO_ENGINE`, or against an OpenSSL built `no-engine`,
to leave them out.

Converted Digest tests: 64 65 72 88 153 154 167 168 206 245 246 258 259 273
335 388 540 551 552 565 579 1001 1002 1030 1060 1061 1071 1072 1079 1095
1229 1284 1285 1286 1412 1418 1437 1568 2024 2026 2027 2076. Each response a
test compares was replaced only after the MD5 value in its place was
reproduced from the test's own user, password, realm, nonce, method and URI,
so the same inputs go into the SHA-256 value. The tests pass on FIPS v5.2.4
and v7 and fail under `WOLFPROV_FORCE_FAIL=1`.

Tests turned off in `tests/data/DISABLED`. In these the mechanism itself
is MD5, so there is no approved algorithm to move them to. Each fails with
a curl error, not a wrong answer:

| Tests | Uses MD5 for | Same protocol with another login, still run |
|---|---|---|
| 821 867 905 | CRAM-MD5 authentication (HMAC-MD5) on IMAP, POP3 and SMTP | 819 820, 865 866, 903 904 (PLAIN and LOGIN) |
| 891 | POP3 CRAM-MD5 with a short server reply | 865 866 |
| 864 | POP3 APOP authentication | 865 866 |

The runner skips these itself because the feature is not built: the 48
NTLM tests and 1310 (NTLM_WB), which need MD4 and DES, and 1451 (SMB).
HTTP Digest with SHA-256 or SHA-512-256 (tests 2058 to 2069) still runs
and passes.
