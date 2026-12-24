`wolfProvider/cjose/cjose-v0.6.2.1-wolfprov-fips.patch` adds support for
testing cjose `v0.6.2.1` with wolfProvider FIPS. It is not needed for
non-FIPS wolfProvider.

`cjose_jwk_hkdf()` in `src/jwk.c` built HKDF from two `HMAC()` calls, with
the HKDF salt as the HMAC key. wolfCrypt FIPS refuses an HMAC key under 112
bits, so the empty salt in `test_cjose_jwk_hkdf` failed. The patch derives
the key with the provider's HKDF (`EVP_KDF`) and leaves the salt parameter
out when the salt is empty. The output is the same. No test is changed or
disabled.

wolfCrypt FIPS v5.2.4 refuses an HKDF salt of 1 to 13 bytes as well. An
empty salt, or one of 14 bytes or more, works on v5.2.4 and v7.
