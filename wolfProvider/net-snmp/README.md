`net-snmp-v5.9.3-wolfprov-fips.patch` and `net-snmp-v5.8-wolfprov-fips.patch`
are the FIPS patches for net-snmp `v5.9.3` and `v5.8`. They change
`configure.d/` and not the generated `configure`, so run `autoreconf -ivf`
after applying one, then configure with `--enable-wolfprov-fips`. Both
make the same changes; the `scapi.c` build fix is only needed in `v5.8`.

- `--enable-wolfprov-fips` turns off MD5 authentication and DES privacy at
  compile time, the same as `--disable-md5 --disable-des`, so the build
  links no `DES_*` or `MD5_*` function. AES privacy stays AES-CFB as
  RFC 3826 defines it. No algorithm is substituted for another.
- `snmplib/scapi.c`: the `pad_size` assignment moves into the DES block so
  the library compiles with DES off. Upstream made the same fix after v5.8.
- New test `T0261snmpv3getSHA256AES_simple`: SNMPv3 get with SHA-256
  authentication and AES privacy.
- New test `T0262snmpv3refuseMD5DES_simple`: `snmpget -a MD5` and
  `snmpget -x DES` must be rejected. It is skipped in a build that still
  has MD5 and DES.
- `Sv3vacmconfigMD5`, `T132snmpv3vacmget_simple` and
  `T142snmpv3vacmgetfail_simple` use SHA in place of MD5 so the SNMPv3 VACM
  tests still run.
- `SKIPIFNOAESCFB` in `testing/fulltests/support/simple_eval_tools.sh`: the
  seven tests that use SNMPv3 privacy first ask `openssl` for AES-128-CFB
  and skip when the provider has none. wolfCrypt FIPS v5 has no AES-CFB, so
  there SNMPv3 is tested with authentication only. FIPS v7 has it and runs
  all seven: `T0261snmpv3getSHA256AES_simple`, `T026snmpv3getSHAAES_simple`,
  `T027snmpv3Defaults_simple`, `T030snmpv3usercreation_simple`,
  `T035snmpv3trapdusermgmt_simple`, `T049snmpv3informpriv_simple`,
  `T050snmpv3trap_simple`.

The test suite skips these tests itself when MD5 and DES are off:

| Test | Algorithm not in the FIPS set |
|---|---|
| `T022snmpv3getMD5_simple` | MD5 |
| `T023snmpv3getMD5AES_simple` | MD5 |
| `T023snmpv3getMD5DES_simple` | MD5, DES |
| `T025snmpv3getSHADES_simple` | DES |

Results with wolfProvider 1.2.2, replace-default:

| net-snmp | Build | Tests run, all pass | Fail under `WOLFPROV_FORCE_FAIL=1` |
|---|---|---|---|
| `v5.8` | FIPS v7, OpenSSL 3.5.5 | 318 | 24 |
| `v5.8` | FIPS v5.2.4, OpenSSL 3.0.22 | 279 | 17 |
| `v5.8` | non-FIPS, OpenSSL 3.0.22 | 323 | 28 |
| `v5.9.3` | FIPS v7, OpenSSL 3.5.5 | 326 | 26 |
| `v5.9.3` | FIPS v5.2.4, OpenSSL 3.0.22 | 287 | 19 |
| `v5.9.3` | non-FIPS, OpenSSL 3.0.22 | 331 | 30 |

Before this change the `v5.9.3` patch kept MD5 and DES in the build and ran
SHA-1 where MD5 was asked for and AES-CBC where DES or AES-CFB was asked
for. That passed on FIPS v5 but is not SNMPv3 as other implementations
speak it, and `snmpd` still linked `DES_cbc_encrypt`, `DES_key_sched` and
`DES_ncbc_encrypt`.

`RUNFULLTESTS` in v5.8 has no `-e` option. Run `make test` without
`TESTOPTS="-e agentxperl"`, or the runner prints its usage text, runs
nothing and `make` still exits 0.
