# wolfSSL Support for Qt

| Directory | Qt version | Approach |
|-----------|------------|----------|
| [qt5/](./qt5/README.md) | Qt 5.12, 5.15 | Patches to qtbase, using wolfSSL's OpenSSL compatibility layer (`--enable-qt`) |
| [qt6/](./qt6/README.md) | Qt 6.12 | A `wolfssl` TLS backend plugin built outside Qt, using wolfSSL's native API. Build steps: [qt6/README.md, "Step by step"](./qt6/README.md#step-by-step-linux) |

The Qt 5 files used to be in this directory. They moved to `qt5/` without
changes; for example `qt/wolfssl-qt-51518-full.patch` is now
`qt/qt5/wolfssl-qt-51518-full.patch`.

Qt 6 loads its TLS implementation at run time from `QTlsBackend` plugins,
so the Qt 5 patches do not apply to Qt 6.
