#!/bin/bash
# build-linux.sh: build the normal world and firmware used for testing, in linux/
. "$(dirname "$0")/env.sh"

rm -rf linux
mkdir -p linux src

# Linux
if [ ! -d "src/linux-$LINUX_VERSION" ]; then
	download "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$LINUX_VERSION.tar.xz" \
		src/linux.tar.xz $LINUX_SHA256
	tar -C src -xf src/linux.tar.xz
	rm src/linux.tar.xz
fi
K="make -s -C src/linux-$LINUX_VERSION ARCH=arm64"
$K KCONFIG_ALLCONFIG="$HERE/linux.config" allnoconfig
$K "$JOBS" Image
cp src/linux-$LINUX_VERSION/arch/arm64/boot/Image linux/

# U-Boot, loads Linux from QEMU's directory
clone https://github.com/u-boot/u-boot.git $UBOOT_VERSION src/u-boot
make -s -C src/u-boot qemu_arm64_defconfig
cat >> src/u-boot/.config <<'EOF'
CONFIG_TEXT_BASE=0x60000000
CONFIG_SEMIHOSTING=y
CONFIG_BOOTDELAY=0
CONFIG_BOOTCOMMAND="load hostfs - 0x42200000 Image && load hostfs - 0x46000000 initrd && setenv bootargs console=ttyAMA0 quiet panic=-1 && booti 0x42200000 0x46000000:${filesize} ${fdt_addr}"
EOF
make -s -C src/u-boot olddefconfig
make -s -C src/u-boot "$JOBS" u-boot.bin
cp src/u-boot/u-boot.bin linux/bl33.bin

# Trusted Firmware-A, with OP-TEE's settings for QEMU
clone https://github.com/TrustedFirmware-A/trusted-firmware-a.git $TFA_VERSION src/tfa
make -s -C src/tfa "$JOBS" PLAT=qemu DEBUG=0 LOG_LEVEL=10 SPD=opteed \
	ENABLE_SME_FOR_NS=2 ENABLE_SME_FOR_SWD=1 \
	ENABLE_SVE_FOR_NS=2 ENABLE_SVE_FOR_SWD=1 \
	ENABLE_FEAT_FGT=2 ENABLE_FEAT_HCX=2 ENABLE_FEAT_ECV=2 \
	QEMU_USE_GIC_DRIVER=QEMU_GICV3 BL32_RAM_LOCATION=tdram \
	BL33="$W/linux/bl33.bin" bl1 bl2 bl31
cp src/tfa/build/qemu/release/bl{1,2,31}.bin linux/

# OP-TEE client library and tee-supplicant
clone https://github.com/OP-TEE/optee_client.git $OPTEE_VERSION src/optee_client
cmake -S src/optee_client -B src/client -DCMAKE_C_COMPILER=${CROSS_COMPILE}gcc \
	-DBUILD_SHARED_LIBS=OFF -DCMAKE_EXE_LINKER_FLAGS=-static \
	-DWITH_TEEACL=OFF -DCFG_WERROR=OFF -DCFG_TEE_SUPP_PLUGINS=OFF \
	-DCFG_ENABLE_SYSTEMD=OFF -DCFG_ENABLE_UDEV=OFF \
	-DCFG_TEE_FS_PARENT_PATH=/tee -DCMAKE_INSTALL_PREFIX="$W/linux/client"
make -s -C src/client "$JOBS" install

${CROSS_COMPILE}gcc -static -O2 -Wall -Werror -o linux/init "$HERE/init.c"
