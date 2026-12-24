krb5-1.20.1-final-wolfprov.patch is needed for core functionality in KRB5 with wolfProvider (specifically for SSKDF usage).
It also modifies the test scripts to not use unsupported algorithms in testing.

krb5-1.20.1-final-wolfprov-fips.patch is the FIPS variant, for wolfCrypt FIPS
v5.2.4 and v7. It provides the same core functionality and:

- makes `aes256-cts-hmac-sha384-192` and `aes128-cts-hmac-sha256-128` the
  default types for new keys and the first choice for tickets;
- computes KBKDF with HMAC and AES-CBC-CTS with AES-CBC, since the v7 module
  has neither;
- moves the tests to those two types. `t_str2key`, `t_cf2`, the SPAKE
  `t_vectors` and the ticket in `t_pac` have new known answers, and `t_pac`
  signs its saved PACs again with AES-SHA2 keys;
- gives every test password that becomes a key 14 or more bytes.

FIPS v7 has no KRB5KDF, so `aes256-cts-hmac-sha1-96` and
`aes128-cts-hmac-sha1-96` do not work there. The KDC, the services and the
clients all need AES-SHA2 keys.

These tests are off in the FIPS patch:

| Test | Needs |
| --- | --- |
| `t_hmac`, `t_mddriver`, `t_mddriver4` | MD4, MD5 |
| `camellia-test`, the Camellia cases in the crypto tests | Camellia |
| `t_invalid` | 3DES, RC4 |
| `t_attr`, `t_attrset`, `t_code`, `t_packet`, `t_remote`, `t_client` (libkrad) | MD5, for RADIUS |
| `t_bindings.py`, `t_rpc.py` | MD5, for GSSAPI channel bindings |
| `t_enctypes.py`, `t_etype_info.py`, `t_fork`: the RC4 and 3DES cases | 3DES, RC4 |
| `t_mkey.py`: the krb5 1.6 database | a 3DES master key |
| `t_dump.py`: the saved dump files | a 6-byte master password |
| `t_general.py`: the empty password case | a password under 14 bytes |
| `t_pkinit.py`, `t_certauth.py` | PKINIT, which CI builds without |
