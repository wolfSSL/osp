`openvpn-v2.6.12-wolfprov.patch` adds support for openvpn `v2.6.12` non FIPS.
`openvpn-v2.6.12-wolfprov-fips.patch` adds support for openvpn `v2.6.12` FIPS.
`openvpn-master-wolfprov.patch` adds support for openvpn `master` branch FIPS and
non FIPS.

The FIPS v7 module has no DH. The FIPS patch sets `dh none` in
`sample/sample-config-files/loopback-server`, which `t_cltsrv.sh` uses, so
the TLS loopback test uses ECDHE. On FIPS v7 a server config needs `dh none`
too, because OpenVPN stops when it cannot load the DH parameters.
