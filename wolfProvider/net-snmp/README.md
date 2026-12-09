`net-snmp-v5.9.3-wolfprov-fips.patch` and `net-snmp-v5.8-wolfprov-fips.patch`
are the FIPS patches for net-snmp `v5.9.3` and `v5.8`, for wolfCrypt FIPS
v5.2.4 and v7. Apply one and build as usual; there is no option to set.

- MD5 authentication and DES privacy are always off, as with
  `--disable-md5 --disable-des`, so the build links no `MD5_*` or `DES_*`
  function. The patch sets this in `configure.d` and in
  `net-snmp-config.h.in`, so it holds with or without `autoreconf`.
- `snmplib/scapi.c` (v5.8 only): builds with DES off, as upstream fixed
  after v5.8.
- New tests `T0261snmpv3getSHA256AES_simple` (SHA-256 authentication, AES
  privacy) and `T0262snmpv3refuseMD5DES_simple` (MD5 and DES refused).
- `Sv3vacmconfigMD5`, `T132` and `T142` use SHA in place of MD5.
- `SKIPIFNOAESCFB`: the seven SNMPv3 privacy tests skip when the provider
  has no AES-CFB. wolfCrypt FIPS v5 has none; FIPS v7 runs them.

The suite skips its MD5 and DES tests (`T022`, `T023`, `T025`) itself.

`RUNFULLTESTS` in v5.8 has no `-e` option. Run `make test` without
`TESTOPTS="-e agentxperl"`, or nothing runs and `make` still exits 0.
