krb5-1.20.1-final-wolfprov.patch is needed for core functionality in KRB5 with wolfProvider (specifically for SSKDF usage).
It also modifies the test scripts to not use unsupported algorithms in testing.

krb5-1.20.1-final-wolfprov-fips.patch provides the same core functionality, additionally removes all non-FIPS testing and
changes all passwords used in testing to be >= 14 bytes as required.

krb5 is not supported on wolfCrypt FIPS v7. The v7 module has no service for
the Kerberos KDFs (KRB5KDF and KBKDF) or for AES-CBC-CTS, and wolfProvider
refuses them there. The FIPS patch is for v5.2.4.
