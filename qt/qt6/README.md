# wolfSSL TLS Backend Plugin for Qt 6

Qt 6 loads its TLS implementation at run time from a `QTlsBackend` plugin in
`plugins/tls`. This directory builds a `wolfssl` backend plugin outside Qt,
against an installed Qt 6.12.

It provides:

* `QSslSocket` and `QSslServer`, client and server, TLS 1.2 and TLS 1.3
* `QDtls` and `QDtlsClientVerifier`, DTLS 1.2 (Qt 6 has no DTLS 1.3
  protocol value)
* certificate verification with `QSslError` reporting,
  `QSslCertificate::verify()`, PKCS#12 import, encrypted private keys
  (PKCS#8 and PEM `DEK-Info`)
* ALPN, SNI, PSK (TLS 1.2 and TLS 1.3), session resumption and session
  tickets
* `QSslEllipticCurve`, `QSslDiffieHellmanParameters`
* system CA certificates on Linux, macOS and Windows (Windows is not tested
  yet)

Not supported: TLS 1.0/1.1, DTLS 1.0, DTLS 1.3, OCSP stapling.

## Step by step (Linux)

The steps below build everything from source on Linux and were tested on
Ubuntu 24.04 (GCC 13) and Debian 13 (GCC 14). Paths are examples:

```bash
export WOLFSSL_PREFIX=$HOME/wolfssl-install   # wolfSSL install
export QT_PREFIX=$HOME/qt-6.12.1              # Qt install
export QT_SRC=$HOME/src/qtbase-6.12.1         # qtbase 6.12.1 source
```

Requirements: CMake 3.22 or later, Ninja, a C++17 compiler, autoconf,
automake, libtool and git. For Qt's own requirements see
https://doc.qt.io/qt-6/linux-building.html.

### 1. Build and install wolfSSL

```bash
git clone https://github.com/wolfssl/wolfssl.git
cd wolfssl
./autogen.sh
./configure --enable-alpn --enable-sni --enable-psk --enable-session-ticket \
    --enable-sessioncerts --enable-secure-renegotiation \
    --enable-des3 --enable-rc2 \
    --enable-dtls --enable-dtls-mtu --enable-dtls13 \
    --prefix=$WOLFSSL_PREFIX \
    CFLAGS="-DWOLFSSL_ALWAYS_VERIFY_CB -DHAVE_EXT_CACHE \
        -DWOLFSSL_ASN_ALLOW_0_SERIAL -DWOLFSSL_CA_NO_SELF_SIG_VERIFY"
make -j$(nproc) && make check
make install
cd ..
```

The plugin is tested with wolfSSL master. The plugin's CMake step rejects
wolfSSL older than 5.9.2 and checks for the required options below.

| Option | Why |
|--------|-----|
| `--enable-alpn` | `QSslConfiguration::setAllowedNextProtocols()` |
| `--enable-sni` | **required**: the client sends the host name |
| `--enable-psk` | `QSslPreSharedKeyAuthenticator` |
| `--enable-session-ticket` | session tickets, `QSsl::SslOptionDisableSessionTickets` |
| `--enable-sessioncerts` | **required**: the peer certificate chain (`QSslSocket::peerCertificateChain()`) |
| `--enable-secure-renegotiation` | the client sends the RFC 5746 indication |
| `--enable-des3`, `--enable-rc2` | optional: private keys and PKCS#12 files encrypted with DES, 3DES or RC2. No TLS cipher suites are added |
| `--enable-dtls`, `--enable-dtls-mtu` | optional: `QDtls` |
| `--enable-dtls13` | not used by the plugin; lets DTLS 1.3 be added later without new flags |
| `-DWOLFSSL_ALWAYS_VERIFY_CB` | **required**: the verify callback runs for every certificate, so Qt can collect all `QSslError`s |
| `-DHAVE_EXT_CACHE` | **required**: session serialization (`QSslConfiguration::sessionTicket()`) and the ticket lifetime hint |
| `-DWOLFSSL_ASN_ALLOW_0_SERIAL` | accepts certificates with serial number 0, as OpenSSL does. Qt's test data uses them |
| `-DWOLFSSL_CA_NO_SELF_SIG_VERIFY` | recommended: a trusted root without an Authority Key Identifier is taken as self-signed, as OpenSSL does, without checking its signature. The plugin loads the system CAs for every connection; without this, each load takes about 20 times longer on recent wolfSSL master. A self-issued key-rollover CA loaded as trusted then also ends the chain. Ignored by wolfSSL that does not have it |

**DTLS needs wolfSSL master.** The plugin calls `wolfSSL_disable_cookie()`,
which was added after 5.9.4. With an older wolfSSL, or one built without
DTLS, the CMake step in step 4 reports `DTLS: OFF` and builds the TLS
plugin only.

### 2. Get the qtbase 6.12.1 source

Qt is built from this source in step 3, and the plugin build compiles a
few files from it in step 4:

```bash
git clone https://code.qt.io/qt/qtbase.git --branch v6.12.1 $QT_SRC
```

The archive `qtbase-everywhere-src-6.12.1.tar.xz` from download.qt.io works
as well.

### 3. Patch and build Qt 6.12.1 without OpenSSL

Qt 6.12.1 turns the `ssl` feature off when it has no TLS backend of its
own. Apply the patch from this directory to the qtbase source, then
configure with `-no-openssl -ssl -dtls`:

```bash
cd $QT_SRC
patch -p1 < /path/to/osp/qt/qt6/qt-patches/0001-Allow-the-ssl-and-dtls-features-without-a-built-in-T.patch
cd ..
mkdir build-qt && cd build-qt
$QT_SRC/configure -release -opensource -confirm-license \
    -nomake examples -nomake tests -nomake doc-snippets -no-gui \
    -prefix $QT_PREFIX \
    -no-openssl -ssl -dtls
cmake --build . --parallel
cmake --install .
cd ..
```

Use `patch`, not `git apply`: when the qtbase source is an archive
unpacked inside another git checkout, `git apply` silently skips the
patch. `patch` prints the files it changed.

The configure summary must show "OpenSSL ... no", "SSL ... yes" and
"DTLS ... yes". This Qt has no TLS backend of its own, so wolfSSL becomes
the default backend once the plugin is installed. Without the patch, a Qt
built without OpenSSL has no `ssl` feature on Linux and `QSslSocket` does
not exist.

The plugin also loads into a Qt that has its OpenSSL backend, but Qt then
keeps OpenSSL as the default and each application must select wolfSSL
(step 5).

`-no-gui` builds only the non-GUI modules (Core, Network, ...), which is
enough for TLS and avoids the OpenGL and X11 development packages. Leave it
out (and `-nomake doc-snippets`) when the application needs Qt GUI or
Widgets, and install the packages listed on the Qt page above.

### 4. Build the plugin and install it into Qt

```bash
cmake -S /path/to/osp/qt/qt6 -B build-plugin -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$QT_PREFIX;$WOLFSSL_PREFIX" \
    -DQT_WOLFSSL_QTBASE_SOURCE=$QT_SRC
cmake --build build-plugin
cmake --install build-plugin --prefix $QT_PREFIX
ls $QT_PREFIX/plugins/tls     # libqwolfsslbackend.so is there
```

`-S` is the plugin source directory, `qt/qt6` of the osp checkout (the
directory with this README and `CMakeLists.txt`). `-B` is a separate build
directory that CMake creates.

`QT_WOLFSSL_QTBASE_SOURCE` is the qtbase source of the Qt found through
`CMAKE_PREFIX_PATH` (step 2). With a Qt from the Qt online installer,
select the "Sources" component; the plugin then finds
`Qt/6.12.1/Src/qtbase` without the option. CMake warns when the source
version differs from the Qt found.

The CMake output shows what was found:

```
-- Qt:        6.12.1 ($QT_PREFIX)
-- qtbase:    6.12.1 ($QT_SRC)
-- wolfSSL:   5.9.4 ($WOLFSSL_PREFIX/lib)
-- DTLS:      ON
-- Installs:  $QT_PREFIX/plugins/tls
```

wolfSSL master reports its version as 5.9.4. If the wolfSSL path is not
`$WOLFSSL_PREFIX/lib`, CMake found another wolfSSL (for example one in
`/usr/local`); delete `build-plugin` and run CMake again with the right
`CMAKE_PREFIX_PATH`. `-DQT_WOLFSSL_DTLS=OFF` builds without DTLS.

`cmake --install` copies `libqwolfsslbackend.so` into the Qt
installation's `plugins/tls`, where every application using that Qt finds
it. CMake picks the Qt prefix only on the first configure of
`build-plugin`; if that run failed (for example, Qt was not found), the
build directory keeps `/usr/local`, hence `--prefix $QT_PREFIX`. To install
elsewhere, give another `--prefix` and let the application find
`<prefix>/plugins` through `QT_PLUGIN_PATH` or
`QCoreApplication::addLibraryPath()`. When deploying an application, copy
the plugin into its `plugins/tls` like Qt's own TLS plugins.

The installed plugin records the Qt and wolfSSL library directories it was
built against (RUNPATH). Check that they resolve to `$QT_PREFIX` and
`$WOLFSSL_PREFIX`, not to a distribution Qt or another libwolfssl:

```bash
readelf -d $QT_PREFIX/plugins/tls/libqwolfsslbackend.so | grep RUNPATH
ldd $QT_PREFIX/plugins/tls/libqwolfsslbackend.so | grep -E 'wolfssl|Qt6'
```

The application itself must also find the Qt in `$QT_PREFIX` (build it
with that Qt; CMake gives it a RUNPATH too). If an older libwolfssl is
installed in a system directory and the application still loads it, set
`LD_LIBRARY_PATH=$WOLFSSL_PREFIX/lib:$QT_PREFIX/lib` for that application
only, for example `LD_LIBRARY_PATH=... ./myapp`. Do not export it in the
shell: it also applies to any other Qt build run from that shell (see
"Tests").

### 5. Use it from an application

Build the application against `$QT_PREFIX` as usual. wolfSSL is the only
TLS backend of this Qt, so no code change is needed:

```cpp
qDebug() << QSslSocket::activeBackend();   /* "wolfssl" */
```

When the Qt installation also has its OpenSSL plugin (or Schannel or
Secure Transport), Qt prefers that one. The application must then select
wolfSSL before the first `QSslSocket`, `QSslConfiguration`,
`QSslCertificate` or `QDtls` is used:

```cpp
QSslSocket::availableBackends();             /* contains "wolfssl" */
QSslSocket::setActiveBackend(u"wolfssl"_s);
```

There is no environment variable to choose the backend.

## Layout

| Path | Contents |
|------|----------|
| `CMakeLists.txt` | Standalone CMake project (`find_package(Qt6)`, `qt_add_plugin`) |
| `tests/backendcheck/` | A quick check that Qt loads the plugin ("Tests") |
| `tests/testserver/` | Qt's network test server without Docker, for `tst_qsslsocket` ("Tests") |
| `cmake/FindWrapWolfSSL.cmake` | Finds wolfSSL (CMake package, else pkg-config) |
| `src/wolfssl/` | The plugin sources |
| `qt-patches/` | `0001`: the Qt change that lets Qt enable `ssl` and `dtls` without OpenSSL (step 3). `0002`: Qt's SSL/DTLS auto-tests adjusted for the wolfSSL backend ("Tests") |

The plugin also compiles a few files from `src/plugins/tls/shared` of the
qtbase source tree: Qt's generic X.509 and key parsing (`qx509_generic`,
`qtlskey_generic`, `qasn1element`), the DTLS base class (`qdtls_base`) and
the macOS keychain reader. Qt's own TLS plugins compile these files too, but
Qt does not install them, so **building the plugin needs the qtbase source
of the same Qt version** (step 2).

## Private Qt API: one build per Qt minor version

`QTlsBackend` is private Qt API, and the plugin links `Qt6::NetworkPrivate`.
Private API has no compatibility promise between Qt minor versions, so build
the plugin against the Qt it will run with, and rebuild it for each new Qt
minor version (6.12 to 6.13). Patch releases (6.12.1 to 6.12.2) keep the
private API. CMake stops with an error when the Qt found is not 6.12
(override with `-DQT_WOLFSSL_IGNORE_QT_VERSION=ON`).

## Tests

The paths and variables are the ones of "Step by step"; `OSP_QT6` is this
directory:

```bash
export OSP_QT6=/path/to/osp/qt/qt6
```

### Quick check: backendcheck

`tests/backendcheck` is a small Qt program that checks the installed
plugin: Qt loads the `wolfssl` backend, it reports wolfSSL's version and
the supported protocols, and the system CA certificates load. Build it
against the Qt of step 3, after step 4:

```bash
cmake -S $OSP_QT6/tests/backendcheck -B build-backendcheck -G Ninja \
    -DCMAKE_PREFIX_PATH=$QT_PREFIX
cmake --build build-backendcheck
build-backendcheck/backendcheck
```

It prints the available and active backends, ends with `PASS` and exits
with 0. `FAIL: wolfssl backend not loaded` means Qt did not find or could
not load the plugin; run it again with `QT_DEBUG_PLUGINS=1` to see why. An
optional argument is a PEM certificate file that the backend parses.

### Network test server for `tst_qsslsocket`

`tst_qsslsocket` and the two `tst_qsslsocket_onDemandCertificates` tests
use Qt's network test server. Qt CI runs it in Docker;
`tests/testserver/setup-local.sh` runs the services these tests need
directly on the host instead: apache2 (443), squid (3128-3130), dante
(1080, 1081), echo and daytime (7, 13) and cyrus IMAP (143, 993), with
their names (`*.test-net.qt.local`) pointing to 127.0.0.1 in `/etc/hosts`.
`tst_qsslsocket` checks all of them in `initTestCase()` and fails as a
whole when one is missing. Without the test server these tests skip their
cases, which `ctest` counts as passed.

Conditions:

* Ubuntu 24.04, Ubuntu 26.04 or Debian 13. Where the distribution has no
  dante-server or xinetd (Debian 13 has no dante-server),
  `fallback-servers.py` (Python 3) stands in for them.
* Run it as root. It installs apache2, squid, cyrus-imapd, dante-server
  and xinetd, changes their configuration and `/etc/hosts`, and lets
  apache2 and cyrus accept the test server's 1024-bit RSA key (OpenSSL
  security level 0). Use a dedicated machine, VM or container.
* Run it again after a reboot.

```bash
sudo $OSP_QT6/tests/testserver/setup-local.sh $QT_SRC
TESTSERVER="-- -DQT_DOCKER_COMPOSE=$OSP_QT6/tests/testserver/docker-compose
    -DQT_DOCKER=$OSP_QT6/tests/testserver/docker-compose
    -DQT_DOCKER_TEST_SERVER=ON"
```

Qt's CMake builds these tests for the test server only when it finds
`docker-compose`, `docker` and the test server's Docker images.
`TESTSERVER` is passed to the developer build's configure below: it points
CMake at `tests/testserver/docker-compose`, a stand-in that does nothing,
because the services already run on the host. Leave `TESTSERVER` empty to
build the tests without the test server.

The test server's certificate is signed with MD5, which wolfSSL refuses;
the test patch skips the cases that need it.

### Qt's SSL and DTLS auto-tests

Qt's own tests for `QSslSocket`, `QSslCertificate`, `QSslKey`, `QDtls`
and the other TLS classes live in the qtbase source. Some expect the
OpenSSL backend; `qt-patches/0002-Run-the-SSL-and-DTLS-auto-tests-with-the-external-wo.patch`
adjusts them for the wolfSSL backend (test files only). Qt builds most of
these tests only in a developer build, so use a second Qt build that is
not installed. The plugin is installed into that build tree.

```bash
cd $QT_SRC
patch -p1 < $OSP_QT6/qt-patches/0002-Run-the-SSL-and-DTLS-auto-tests-with-the-external-wo.patch
grep -c QT_FEATURE_wolfssl tests/auto/network/ssl/qsslsocket/tst_qsslsocket.cpp   # 2
cd ..
mkdir build-qt-dev && cd build-qt-dev
$QT_SRC/configure -developer-build -opensource -confirm-license \
    -nomake examples -nomake doc-snippets -no-gui \
    -no-openssl -ssl -dtls $TESTSERVER
TESTS="tst_qsslsocket tst_qsslcertificate tst_qsslkey tst_qsslcipher
    tst_qsslellipticcurve tst_qsslerror tst_qssldiffiehellmanparameters
    tst_qsslserver tst_qasn1element tst_qpassworddigestor
    tst_qsslkeyingmaterial tst_qdtls tst_qdtlscookie
    tst_qsslsocket_onDemandCertificates_member
    tst_qsslsocket_onDemandCertificates_static"
cmake --build . --parallel --target Network $TESTS

cmake -S $OSP_QT6 -B ../build-plugin-dev -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$PWD;$WOLFSSL_PREFIX" \
    -DQT_WOLFSSL_QTBASE_SOURCE=$QT_SRC
cmake --build ../build-plugin-dev
cmake --install ../build-plugin-dev --prefix $PWD   # ./plugins/tls

unset LD_LIBRARY_PATH QT_PLUGIN_PATH
ctest -R "ssl|dtls|passworddigestor|asn1element" -E ocsp \
    --output-on-failure -j1
```

The tests must load the Qt libraries and plugins of this developer build.
An `LD_LIBRARY_PATH` that contains `$QT_PREFIX/lib` (or another Qt), or a
`QT_PLUGIN_PATH`, makes them load the Qt installed in step 3 or its
plugins instead, and several tests fail; hence the `unset`. Check with:

```bash
tests/auto/network/ssl/qsslsocket/tst_qsslsocket 2>&1 | grep 'SSL library'
ldd tests/auto/network/ssl/qsslkey/tst_qsslkey | grep Qt6
ldd plugins/tls/libqwolfsslbackend.so | grep -E 'wolfssl|Qt6'
```

The first line must say `Using SSL library wolfSSL 5.9.4`, the Qt
libraries must come from this build directory's `lib`, and libwolfssl from
`$WOLFSSL_PREFIX/lib`.

`$QT_SRC` already has `qt-patches/0001` from step 3; the test patch only
touches `tests/`, so the Qt installed in step 3 is not affected. The
developer build of QtNetwork and these tests takes about 15 minutes on
4 cores.

Expected: all 15 tests pass. With the network test server,
`tst_qsslsocket` reports 633 passed / 0 failed / 82 skipped (OpenSSL-only
cases, MD5-signed certificates and 8192-bit RSA keys); without it, its
cases are skipped.

Results on Ubuntu 24.04 (GCC 13) with wolfSSL master, 2026-12-04: the 15
auto-tests pass (`tst_qsslsocket` skipped without the test server).
With `setup-local.sh` on Ubuntu 24.04 and on Debian 13 (WSL, GCC 14):
`tst_qsslsocket` 633 passed / 0 failed / 82 skipped.

## Support

support@wolfssl.com
