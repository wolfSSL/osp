#!/bin/bash
# sweep.sh <wolfcrypt|fips>: build the core with each algorithm turned off.
. "$(dirname "$0")/env.sh"
fips=()
[ "$1" = fips ] && fips=(CFG_WOLFCRYPT_FIPS=y CFG_CRYPTO_MD5=n)

rc=0
for a in MD5 SHA1 SHA224 SHA256 SHA384 SHA512 SHA512_256 SHA3_224 SHA3_256 \
	SHA3_384 SHA3_512 SHAKE128 SHAKE256 AES ECB CBC CTR CTS XTS CCM GCM \
	CMAC HMAC CBC_MAC RSA RSASSA_NA1 ECC ED25519; do
	[ "$1-$a" = fips-MD5 ] && continue
	rm -rf sweep
	if make -s -C optee_os "$JOBS" PLATFORM=vexpress-qemu_armv8a CFG_ARM64_core=y \
		CFG_ARM_GICV3=y CROSS_COMPILE64=$CROSS_COMPILE O="$W/sweep" \
		CFG_CRYPTOLIB_NAME=wolfcrypt CFG_CRYPTOLIB_DIR=core/lib/wolfcrypt \
		CFG_WITH_SOFTWARE_PRNG=n CFG_WOLFCRYPT_RNDR_SEED=y "${fips[@]}" \
		CFG_CRYPTO_$a=n "$W/sweep/core/tee.elf" > sweep.log 2>&1; then
		echo "$1 without $a: ok"
	else
		echo "$1 without $a: FAILED"
		grep -m5 -E 'error:|multiple definition|undefined reference|\*\*\*' sweep.log || true
		rc=1
	fi
done
exit $rc
