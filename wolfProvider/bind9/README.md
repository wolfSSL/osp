`wolfProvider/bind9/bind9-v9.18.28-wolfprov.patch` adds support for 
testing bind9 `v9.18.28` with non-FIPS wolfProvider. This test specifically
tests differences in ossl and provider expected returns with DH test.

`wolfProvider/bind9/bind9-v9.18.28-wolfprov-fips.patch` adds support for testing bind9 with wolfProvider FIPS.
The changes do not modify bind9 source code, only trim tests that use non-FIPS approved algorithms.

wolfCrypt FIPS refuses an HMAC key under 112 bits (14 bytes). In
`tests/isc/hmac_test.c` the FIPS patch lets `isc_hmac_init()` fail for a key
under 14 bytes, which covers the empty key and the 4-byte key `Jefe` of each
SHA digest. If the key is accepted, the vector is still checked. The
`isc_hmac_init`, `isc_hmac_reset` and `isc_hmac_final` tests get a 16-byte
key in place of the empty one. No vector is removed.

The FIPS v7 module refuses RSA keys under 2048 bits, for signing and for
verifying. `sig_test` in `tests/dns/dst_test.c` used a 1024-bit RSASHA256 key,
so the FIPS patch replaces it with a 2048-bit test key
(`Ktest.+008+30499`) and the matching signature over the same data.

The FIPS v7 module has no DH, so wolfProvider does not offer it there. When
the provider has no DH, `dh_test` checks that loading a DH key fails, and
`cmp_test` skips its DH keys. Both still run in full with other wolfCrypt
versions. TKEY in Diffie-Hellman mode does not work on FIPS v7.
