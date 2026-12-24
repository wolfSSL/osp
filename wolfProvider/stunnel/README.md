This patch adds support for testing stunnel with `WOLFPROV_FORCE_FAIL=1`
environment variable, which is used to simulate provider failures during
testing. It is only needed if you are testing wolfProvider with
`WOLFPROV_FORCE_FAIL=1`.
The patch includes modifications to certificate generation and session
resumption tests to properly handle this test mode.

`tests/certs/maketestcert.sh` writes `server_cert.p12` without encryption or a
MAC. OpenSSL before 3.2 encrypts a PKCS#12 file with an 8-byte PBKDF2 salt,
which the FIPS v7 module refuses, and then no test certificate is installed.
No test that this patch keeps loads the file.
