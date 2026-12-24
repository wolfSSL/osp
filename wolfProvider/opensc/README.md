`wolfProvider/opensc/opensc-0.25.1-wolfprov.patch` adds wolfProvider support 
for opensc version `0.25.1`. This patch disables SM4 and some tests with PKCS11SPY.

The FIPS v7 module refuses RSA keys under 2048 bits, and wolfProvider refuses
SHA-1 signature verification on it. The patch changes the tests to match, and
the same patch still runs on non-FIPS wolfProvider and on FIPS v5:

- key 01 in `tests/common.sh` is RSA-3072 in place of RSA-1024, and the key in
  `test-pkcs11-tool-unwrap-wrap-test.sh` is RSA-2048;
- `test-pkcs11-tool-sign-verify.sh` checks whether OpenSSL refuses SHA-1
  verification. If it does, the OpenSSL SHA-1 step is not required to pass, the
  way the script already treats RHEL 9. SoftHSM still verifies the signature.
