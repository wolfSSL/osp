#!/bin/bash
# test.sh <wolfcrypt|fips> <xtest arguments>...: run xtest once per argument on
# the core from build-core.sh. Any difference from expected-<variant>.txt fails.
. "$(dirname "$0")/env.sh"
variant=$1
shift

if [ ! -d src/optee_test ]; then
	clone https://github.com/OP-TEE/optee_test.git $OPTEE_VERSION src/optee_test
	git -C src/optee_test apply "$PORT/optee_test-$OPTEE_VERSION-ccm-length.patch"
fi
make -s -C src/optee_test/ta "$JOBS" TA_DEV_KIT_DIR="$W/core/export-ta_arm64" \
	O="$W/src/test_ta" > src/test_ta.log 2>&1
cmake -S src/optee_test -B src/xtest -DCMAKE_C_COMPILER=${CROSS_COMPILE}gcc \
	-DOPTEE_TEST_SDK="$W/core/export-ta_arm64" -DCFG_PKCS11_TA=y \
	-DCMAKE_PREFIX_PATH="$W/linux/client" \
	-DCMAKE_C_FLAGS="-w -I$W/linux/client/include" \
	-DCMAKE_EXE_LINKER_FLAGS="-static -L$W/linux/client/lib" \
	-DCMAKE_DISABLE_FIND_PACKAGE_OpenSSL=ON > /dev/null
make -s -C src/xtest "$JOBS" xtest > src/xtest.log 2>&1

rm -rf root run
mkdir -p root/{bin,dev,proc,sys,tee,lib/optee_armtz} run
mkdir -m 1777 root/tmp
cp linux/init root/
ln -s /init root/bin/sh
cp linux/client/sbin/tee-supplicant src/xtest/host/xtest/xtest root/bin/
${CROSS_COMPILE}strip root/bin/tee-supplicant root/bin/xtest
find src/test_ta -name '*.ta' -exec cp {} root/lib/optee_armtz/ \;
cp core/ta/pkcs11/*.ta root/lib/optee_armtz/
printf '/bin/xtest %s\n' "$@" > root/commands
(cd root && find . | cpio -o -H newc -R 0:0 --quiet | gzip -1) > run/initrd

cp linux/Image linux/bl*.bin run/
cp core/core/tee-header_v2.bin run/bl32.bin
cp core/core/tee-pager_v2.bin run/bl32_extra1.bin
cp core/core/tee-pageable_v2.bin run/bl32_extra2.bin
boot run "${TEST_TIMEOUT:-900}" 'E/TC:.* Panic'

log=run/normal.log
grep -aE '^RUN|subtests? of which|test cases? of which' $log || true
if [ "$(grep -ac 'test cases\? of which' $log)" -ne $# ] || ! grep -aq 'TESTS DONE' $log; then
	echo "The tests did not finish"
	tail -n 20 $log run/secure.log
	exit 1
fi

names() # <result>
{
	tr -d '\r' < $log | sed -nE "s/^ +((regression|pkcs11)_[^ ]+) $1.*/\1/p" | sort -u
}
names FAILED > run/failed.txt
names OK > run/passed.txt
grep -v '^#' "$HERE/expected-$variant.txt" | sort -u > run/expected.txt

new=$(comm -23 run/failed.txt run/expected.txt)
fixed=$(comm -12 run/passed.txt run/expected.txt)
[ -z "$new" ] || printf 'Failed:\n%s\n' "$new"
[ -z "$fixed" ] || printf 'Passed, but listed in expected-%s.txt:\n%s\n' "$variant" "$fixed"
[ -z "$new$fixed" ] || exit 1
echo "$variant: $(wc -l < run/passed.txt) passed, $(wc -l < run/failed.txt) expected failures"
