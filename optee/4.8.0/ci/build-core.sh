#!/bin/bash
# build-core.sh <wolfcrypt|fips> [make option]...: build OP-TEE in core/, then
# boot it up to the normal world. For fips this includes sealing the module,
# and checking that a changed module does not boot.
# WOLFSSL_DIR: wolfSSL source to use instead of FIPS Ready.
. "$(dirname "$0")/env.sh"
variant=$1
shift

if [ ! -d optee_os ]; then
	clone https://github.com/OP-TEE/optee_os.git $OPTEE_VERSION optee_os
	git -C optee_os apply "$PORT/optee_os-$OPTEE_VERSION-wolfcrypt.patch"
	if [ -n "${WOLFSSL_DIR:-}" ]; then
		cp -r "$WOLFSSL_DIR" optee_os/core/lib/wolfcrypt/wolfssl
	else
		download https://www.wolfssl.com/$FIPS_READY.zip fips-ready.zip \
			$FIPS_READY_SHA256
		unzip -q fips-ready.zip
		mv $FIPS_READY optee_os/core/lib/wolfcrypt/wolfssl
	fi
fi

opts=(PLATFORM=vexpress-qemu_armv8a CFG_ARM64_core=y CFG_ARM_GICV3=y
	CFG_USER_TA_TARGETS=ta_arm64 CFG_TEE_CORE_LOG_LEVEL=2
	CROSS_COMPILE64="$CROSS_COMPILE" O="$W/core"
	CFG_CRYPTOLIB_NAME=wolfcrypt CFG_CRYPTOLIB_DIR=core/lib/wolfcrypt
	CFG_WITH_SOFTWARE_PRNG=n CFG_WOLFCRYPT_RNDR_SEED=y "$@")
[ "$variant" = fips ] && opts+=(CFG_WOLFCRYPT_FIPS=y CFG_CRYPTO_MD5=n)

core_boot() # <core image>
{
	mkdir -p secure
	cp linux/bl*.bin secure/
	cp core/core/tee-header_v2.bin secure/bl32.bin
	cp core/core/tee-pageable_v2.bin secure/bl32_extra2.bin
	cp "$1" secure/bl32_extra1.bin
	head -c 4096 /dev/zero > secure/bl33.bin
	boot secure 60 'switching to normal world|Panic'
}

check_log() # <text>
{
	grep -aq "$1" secure/secure.log && return
	echo "Not found on the secure console: $1"
	cat secure/secure.log
	exit 1
}

core=core/core/tee-pager_v2.bin
make -s -C optee_os "$JOBS" "${opts[@]}"
core_boot $core
if [ "$variant" = fips ]; then
	check_log 'FIPS self test: -203, in-core hash'
	hash=$(grep -aoE 'in-core hash [0-9A-F]{128}' secure/secure.log | cut -d' ' -f3)
	make -s -C optee_os "$JOBS" "${opts[@]}" CFG_WOLFCRYPT_FIPS_HASH="$hash"

	# Change one bit in the module
	sym() { ${CROSS_COMPILE}nm core/core/tee.elf | awk -v s="$1" '$3 == s { print $1 }'; }
	offset=$((0x$(sym wolfCrypt_FIPS_first) - 0x$(sym __text_start)))
	python3 -c 'import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[int(sys.argv[2])] ^= 1
open("changed.bin", "wb").write(b)' $core "$offset"
	core_boot changed.bin
	check_log 'FIPS self test: -203'

	core_boot $core
	check_log 'wolfCrypt FIPS: self tests passed'
fi
check_log 'switching to normal world'
echo "$variant: boots"
