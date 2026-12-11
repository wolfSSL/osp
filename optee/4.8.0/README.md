# wolfCrypt as the OP-TEE 4.8.0 core crypto library

This patch adds wolfCrypt to [OP-TEE](https://github.com/OP-TEE/optee_os) as a third choice for the core's crypto library, next to LibTomCrypt and Mbed TLS. Trusted applications, including the built-in PKCS#11 TA, then use wolfCrypt without any changes. It can optionally build the wolfCrypt FIPS module with its power-on self-test and in-core integrity check.

Status: tested on QEMU (Armv8-A) only. The FIPS option has been tested with FIPS Ready, which is not a validated module.

| File | Purpose |
| :--- | :--- |
| `optee_os-4.8.0-wolfcrypt.patch` | The port, for `optee_os` 4.8.0 |
| `optee_test-4.8.0-ccm-length.patch` | Optional `xtest` case 4018, AES-CCM payload length checks |

The patches do not contain wolfSSL.

## Building

Apply the patch and copy in the wolfSSL 5.9.4 FIPS Ready source, available from [wolfssl.com](https://www.wolfssl.com/download/):

```sh
git clone --branch 4.8.0 https://github.com/OP-TEE/optee_os.git
cd optee_os
git apply <path-to-osp>/optee/4.8.0/optee_os-4.8.0-wolfcrypt.patch
unzip -q <path-to>/wolfssl-5.9.4-gplv3-fips-ready.zip
mv wolfssl-5.9.4-gplv3-fips-ready core/lib/wolfcrypt/wolfssl
```

Do not run `configure` in the wolfSSL directory: its `config.h` would hide OP-TEE's.

Then add these to the usual OP-TEE build command for the platform:

```sh
make PLATFORM=<platform> CFG_ARM64_core=y \
    CFG_CRYPTOLIB_NAME=wolfcrypt CFG_CRYPTOLIB_DIR=core/lib/wolfcrypt \
    CFG_WITH_SOFTWARE_PRNG=n
```

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `CFG_WOLFCRYPT_ARM_CE` | `y` | Use the Armv8 AES, SHA-2 and SHA-3 instructions. The core does not boot on a CPU without the AES instructions |
| `CFG_WOLFCRYPT_FIPS` | `n` | Build the FIPS module |
| `CFG_WOLFCRYPT_FIPS_HASH` | empty | The in-core integrity hash, see below |
| `CFG_WOLFCRYPT_RNDR_SEED` | `n` | Seed from the Armv8.5 RNDRRS instruction, for QEMU and evaluation only |

wolfCrypt's DRBG is seeded from the platform's `hw_get_random_bytes()`. A product needs a real entropy source there.

### FIPS

The integrity hash covers the module's code, so it changes with every core image and the core is built twice:

1. Build with `CFG_WOLFCRYPT_FIPS=y CFG_CRYPTO_MD5=n`, and boot it. The core stops and prints `FIPS self test: -203, in-core hash <hash>`.
2. Build again with the same options plus `CFG_WOLFCRYPT_FIPS_HASH=<hash>`.

The second image prints `wolfCrypt FIPS: self tests passed`. The hash does not depend on where the core is loaded.

## Limits

* DES/3DES, DSA, DH, SM2/3/4 and X25519 are off.
* SHA-1 runs in C with wolfSSL 5.9.4, which has no Armv8 assembly for it.
* `CFG_WITH_PAGER=y` is not supported.
* Operations that use the RNG or a private key run one at a time.
* Interrupts are masked while SIMD registers are in use: up to 4 KB of data for AES and SHA-2, one block for SHA-3.
* A FIPS module refuses some inputs that OP-TEE allows, such as signing with RSA-1024 or P-192, AES-GCM IVs under 96 bits and HMAC keys under 14 bytes. The calling TA often panics.

## Testing

Run OP-TEE's `xtest` on the new core. These failures are expected:

* Both builds: DH and DSA, and AES-XTS with two identical key halves, which wolfCrypt refuses.
* FIPS: the inputs listed under Limits. HKDF and PBKDF2 use HMAC, so their short inputs fail as well.
* FIPS, PKCS#11: several tests use MD5 or short HMAC keys throughout. Our results come from a test copy that skips or replaces those, and that reopens the session between the HKDF and PBKDF2 cases so that one panic does not fail the rest.

### CI

`.github/workflows/optee.yml` runs these tests on QEMU using the scripts in `ci/`, for wolfCrypt and for FIPS Ready. Any difference from `ci/expected-*.txt` fails the job. Pull requests run `xtest` level 0. Nightly runs use level 15, and also test wolfSSL's master branch and build without each algorithm in turn.

To run it on Ubuntu 24.04, install the packages listed in `ci/action.yml`, then in an empty directory:

```sh
<path-to-osp>/optee/4.8.0/ci/build-linux.sh
<path-to-osp>/optee/4.8.0/ci/build-core.sh fips
<path-to-osp>/optee/4.8.0/ci/test.sh fips "-t regression" "-t pkcs11"
```
