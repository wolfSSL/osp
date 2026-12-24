`wolfProvider/libfido2/libfido2-1.15.0-wolfprov-fips.patch` adds testing support 
for libfido2 with FIPS wolfprovider. To use this patch make sure to set the flag
`HAVE_FIPS` to `ON` when configuring libfido2. This will disable EdDSA tests.

The TPM attestation tests in `regress/cred.c` verify an RSA SHA-1 signature
(COSE `RS1`). wolfProvider refuses SHA-1 signature verification on FIPS v7 and
allows it on FIPS v5. With `HAVE_FIPS` on, the patch checks which one it runs
on and expects `FIDO_ERR_INVALID_SIG` where SHA-1 is refused, the same result
as setting `FIDO_REGRESS_RS1_XFAIL`. On FIPS v7 an application can not verify a
TPM attestation that uses `RS1`.
