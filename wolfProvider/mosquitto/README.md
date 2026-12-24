`mosquitto-v2.1.2-wolfprov.patch` adds support for testing mosquitto `v2.1.2`
with FIPS and non-FIPS wolfProvider. It only changes test files.

The TLS-PSK tests use the 4-byte key `deadbeef`. A plain PSK cipher suite
then derives the TLS keys from a 12-byte secret, and wolfCrypt FIPS refuses
an HMAC key under 14 bytes. The tests passed only when OpenSSL picked a
DHE-PSK suite, which adds the DH secret. FIPS v7 has no DH, so the patch
gives both PSK tests a 16-byte key. Use a PSK of at least 16 bytes with FIPS.
