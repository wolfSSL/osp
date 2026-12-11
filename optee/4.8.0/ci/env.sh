# shellcheck shell=bash disable=SC2034
# Sourced by the other scripts. Everything is built under the current directory.
set -euo pipefail

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
PORT=$(dirname "$HERE")
W=$PWD
export CROSS_COMPILE=aarch64-linux-gnu-
JOBS=-j$(nproc)

OPTEE_VERSION=4.8.0
TFA_VERSION=v2.13.0
UBOOT_VERSION=v2025.07
LINUX_VERSION=6.12.60
LINUX_SHA256=a63096b2147411d683cecbf87622bb2ff4885bac2b3641d3d4f10250c89cdcf8
FIPS_READY=wolfssl-5.9.4-gplv3-fips-ready
FIPS_READY_SHA256=f1dc8081a41c8cbb02fd6c67edff9d79e35038d647b6290b1e2ff7d9f81ac647

clone() # <url> <tag> <directory>
{
	[ -d "$3" ] || git -c advice.detachedHead=false clone -q --depth 1 \
		--branch "$2" "$1" "$3"
}

download() # <url> <file> <sha256>
{
	[ -f "$2" ] || curl -sSfL --retry 3 -o "$2" "$1"
	echo "$3  $2" | sha256sum -c --quiet
}

# Boot the firmware in <directory> until QEMU exits, <pattern> is on the
# secure console or the timeout, in seconds, ends.
boot() # <directory> <timeout> [pattern]
{
	local pid end=$((SECONDS + $2))

	rm -f "$1"/normal.log "$1"/secure.log
	(cd "$1" && exec qemu-system-aarch64 -display none -nic none -smp 2 \
		-cpu max,pauth-impdef=on -m 1057 -no-reboot -bios bl1.bin \
		-machine virt,acpi=off,secure=on,gic-version=3 \
		-semihosting-config enable=on,target=native -monitor none \
		-serial file:normal.log -serial file:secure.log \
		</dev/null >qemu.log 2>&1) &
	pid=$!
	while kill -0 $pid 2>/dev/null && [ $SECONDS -lt $end ]; do
		[ -n "${3:-}" ] && grep -aqE "$3" "$1/secure.log" 2>/dev/null && break
		sleep 0.2
	done
	kill $pid 2>/dev/null || true
	wait $pid 2>/dev/null || true
}
