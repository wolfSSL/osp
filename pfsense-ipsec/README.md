# pfSense kernel IPsec on wolfCrypt

These instructions make pfSense kernel IPsec (AES-GCM ESP) run on wolfCrypt,
using wolfSSL's FreeBSD kernel module (`libwolfssl.ko`) registered as a
crypto(9) driver. They cover the open-source (non-FIPS) build of wolfSSL. For
a FIPS build, contact wolfSSL.

pfSense itself is not patched. The firewall gets one kernel module, a line in
`/boot/loader.conf.local` and two GUI settings.

## How it works

strongSwan negotiates the keys and installs the IPsec SAs in the kernel. The
kernel then opens one crypto(9) session per SA, and the driver with the
highest priority among those that `net.inet.ipsec.crypto_support` allows
takes it. By default FreeBSD's own drivers qualify too (cryptosoft,
`aesni.ko`, `ossl.ko`), and SAs can silently land on them.

The wolfSSL driver registers as both a software and a hardware driver, while
FreeBSD's software drivers register as software only. Setting
`net.inet.ipsec.crypto_support` to `16777216` (`CRYPTOCAP_F_HARDWARE`) makes
IPsec use only hardware drivers, so the wolfSSL driver is the only one left,
and any SA that it cannot handle is refused instead of handed to FreeBSD's
crypto.

## wolfSSL version

Use wolfSSL with the FreeBSD kernel module changes for pfSense IPsec from
<https://github.com/wolfSSL/wolfssl/pull/12673>. Until they are in a release,
build from that pull request's branch, as in step 6 below. The changes:

- align the driver's session data, so that the driver uses AES-NI. Without
  this, wolfSSL quietly uses its C AES.
- stop `aes.c` from allocating memory while the vector registers are in use,
  which a FreeBSD kernel does not allow. Without this, a kernel with
  INVARIANTS panics on the first AES-CBC packet once AES-NI is used.
- stop the driver from attaching while pfSense Plus's IPsec-MB accelerator
  (`iimb.ko`) is loaded. See "Other crypto accelerators".

## Building

The module must be built against the kernel that it loads into. pfSense does
not publish its kernel source, so the module is built against upstream FreeBSD
`sys/` at a commit with the same kernel version (`kern.osreldate`) as the
firewall, with the kernel options taken from the firewall itself. pfSense CE
2.9.0 and 2.9.2, and pfSense Plus 26.07 and 26.07.2, all report `1600018`, the
same version as FreeBSD commit `4bdcff554368` (16.0-CURRENT). Of these
releases, only CE 2.9.0 was tested with this build. The same version number
does not prove that the module works, so test it on each release before you
rely on it. For a firewall that reports another version, find the matching
FreeBSD commit first.

pfSense cannot build software itself, so the build runs on a separate FreeBSD
amd64 machine. We built on FreeBSD 16.0-CURRENT with clang 21. The build
machine does not need a connection to the firewall.

1. On the firewall, check the kernel version and save the kernel
   configuration:

   ```sh
   sysctl -n kern.osreldate
   sysctl -n kern.conftxt > /tmp/pfsense.conf
   ```

   Copy `/tmp/pfsense.conf` to the build machine, for example with
   Diagnostics > Command Prompt > Download File in the pfSense GUI.

2. On the build machine, install the tools that the wolfSSL build needs:

   ```sh
   pkg install -y git autoconf automake libtool
   ```

3. Fetch FreeBSD `sys/` at the matching commit:

   ```sh
   SHA=4bdcff55436859420e090afb0e6932bab794baa4
   mkdir -p $HOME/freebsd-src
   fetch -o - https://codeload.github.com/freebsd/freebsd-src/tar.gz/$SHA | \
       tar -xzf - -C $HOME/freebsd-src --strip-components 1 "freebsd-src-$SHA/sys/*"
   ```

4. The kernel build expects clang's own headers next to `sys/`. Link them to
   the headers of the build machine's compiler. `ls -d /usr/lib/clang/*/include`
   shows the directory.

   ```sh
   mkdir -p $HOME/freebsd-src/contrib/llvm-project/clang/lib
   ln -s /usr/lib/clang/21/include \
       $HOME/freebsd-src/contrib/llvm-project/clang/lib/Headers
   ```

5. Generate the kernel build directory from the firewall's configuration.
   Upstream `config(8)` rejects the options that only Netgate's kernel has:
   `NETGRAPH_ETF`, and on pfSense Plus also `IXGBE_ETHERSWITCH` and
   `acpi_netgate_mec`. Remove them:

   ```sh
   grep -vE 'NETGRAPH_ETF|IXGBE_ETHERSWITCH|acpi_netgate_mec' \
       /path/to/pfsense.conf > $HOME/freebsd-src/sys/amd64/conf/PFSENSE
   cd $HOME/freebsd-src/sys/amd64/conf && config -d $HOME/kobj-pfsense PFSENSE
   ```

   If `config` rejects another option or device, remove that line in the
   same way.

6. Build wolfSSL with the crypto(9) driver:

   ```sh
   git clone -b bsdkm-pfsense-ipsec https://github.com/LinuxJedi/wolfssl.git $HOME/wolfssl
   cd $HOME/wolfssl
   ./autogen.sh
   ./configure CC=cc CXX=c++ \
       --enable-freebsdkm --enable-cryptonly \
       --enable-freebsdkm-crypto-register \
       --enable-aesni --enable-aesni-with-avx --enable-crypttests \
       --with-kernel-source=$HOME/freebsd-src/sys
   make KERNBUILDDIR=$HOME/kobj-pfsense
   ```

   `CC=cc CXX=c++` selects FreeBSD's own compiler (clang). Without it,
   `configure` uses GCC if it is installed, and GCC adds vector instructions
   outside the AES-NI code, which are not safe in a kernel module.

The module is `bsdkm/libwolfssl.ko`. Build it again for every pfSense release
whose kernel version or configuration differs.

## Installing on the firewall

1. Before loading the module on pfSense Plus, turn off IPsec-MB and check
   that `kldstat | grep iimb` prints nothing. See "Other crypto
   accelerators".

2. Copy `libwolfssl.ko` to the firewall, install it and load it at boot:

   ```sh
   install -m 0555 libwolfssl.ko /boot/modules/libwolfssl.ko
   kldxref /boot/modules
   echo 'libwolfssl_load="YES"' >> /boot/loader.conf.local
   ```

3. In the pfSense GUI:
   - System > Advanced > System Tunables: add
     `net.inet.ipsec.crypto_support` = `16777216`.
   - System > Advanced > Miscellaneous: Cryptographic Hardware = none, and
     on pfSense Plus, IPsec-MB unticked.
   - VPN > IPsec: AES-GCM with a 128-bit ICV for every Phase 2, and no AH.
     Tunnels that use anything else will not come up.

4. Reboot.

If the module ever fails to load, every IPsec SA is refused, so tunnels stay
down rather than run on other crypto.

## Checking that it works

Run these on the firewall after the reboot:

| Check | Command | Expected |
|---|---|---|
| Module loaded | `kldstat \| grep libwolfssl` | `libwolfssl.ko` listed |
| Driver self-tests | `grep libwolf0 /var/run/dmesg.boot` | `test_aes_cbc_big: passed`, `test_aes_gcm: passed`, and `driver loaded:` with the driver's ID |
| IPsec restricted | `sysctl net.inet.ipsec.crypto_support` | `16777216` |
| No IPsec-MB | `kldstat \| grep iimb` | No output |

To see which driver handles the packets, run this while a tunnel carries
traffic, and stop it with Ctrl-C after a few seconds. Only
`wolfkdriv_process` should appear.

```sh
kldload dtraceall
dtrace -Z -n 'fbt::wolfkdriv_process:entry, fbt::swcr_process:entry, fbt::aesni_process:entry { @[probefunc] = count(); }'
```

To check that the driver uses AES-NI without allocating memory in vector
register sections, run this the same way. AES-GCM should show about 4 FPU
sections per request and no `malloc inside FPU section` line. No FPU
sections at all means that the driver is using C AES.

```sh
dtrace -Z -n '
fbt::wolfkdriv_process:entry { self->in = 1; @["requests"] = count(); }
fbt::wolfkdriv_process:return { self->in = 0; }
fbt::fpu_kern_enter:entry /self->in/ { self->fpu++; @["FPU sections"] = count(); }
fbt::fpu_kern_leave:entry /self->in && self->fpu > 0/ { self->fpu--; }
fbt::malloc:entry /self->in && self->fpu > 0/ { @["malloc inside FPU section"] = count(); }'
```

## Other crypto accelerators

Two accelerators take AES-GCM traffic before the wolfSSL driver does, even
with `net.inet.ipsec.crypto_support` set to `16777216`. Turn both off, or
IPsec does not use wolfCrypt:

- **IPsec-MB** (`iimb.ko`, pfSense Plus only). Untick IPsec-MB in System >
  Advanced > Miscellaneous, save and reboot. `kldstat | grep iimb` must print
  nothing. While it is on, pfSense Plus offers every new crypto session to
  `iimb.ko` before any crypto(9) driver, and on pfSense Plus 26.07 loading a
  wolfSSL module while it was on crashed the firewall. The driver does not
  attach while `iimb.ko` is loaded, and logs:

  ```
  error: iimb.ko (IPsec-MB) is loaded: not attaching. Turn off IPsec-MB and reboot.
  ```

  If `iimb.ko` loads later in the boot than the wolfSSL module, the module
  logs `error: iimb.ko (IPsec-MB) was loaded` and stays loaded, but IPsec may
  not use it.

- **Intel QAT**, and other crypto hardware. Set Cryptographic Hardware to
  none on the same page, save and reboot. If `kldstat | grep qat` still lists
  modules, add this line to `/boot/loader.conf.local` and reboot:

  ```
  dev.qat_ocf.0.enable=0
  ```

  The QAT modules then stay in `kldstat`, but `sysctl dev.qat_ocf.0.enable`
  must print `0`.

Check both again after every reboot that follows a settings change or a
pfSense update.

## Unloading the module

`kldunload libwolfssl` waits until no IPsec tunnel uses the module, so it
hangs while tunnels are up. Stop IPsec first (Status > Services).

## Turning the module off for a pfSense update

A pfSense update keeps `/boot/modules/libwolfssl.ko` and
`/boot/loader.conf.local`. If the module is still turned on, the new kernel
loads a module that was built for the old kernel. FreeBSD only refuses such a
module if the kernel is older or from another major version, or if a kernel
function that the module calls is gone. Other changes in the kernel go
unnoticed, and can crash it. Turn the module off before you start the update.

Before the update:

1. Save the kernel version and configuration:

   ```sh
   sysctl -n kern.osreldate > /root/osreldate.before
   sysctl -n kern.conftxt > /root/conftxt.before
   ```

2. In System > Advanced > System Tunables, change
   `net.inet.ipsec.crypto_support` to `50331648`, the FreeBSD default, then
   save and apply. With `16777216` and no module, AES-GCM tunnels do not come
   up.
3. Stop the module from loading at boot:

   ```sh
   sed -i '' 's/^libwolfssl_load=/#&/' /boot/loader.conf.local
   ```

4. Run the update.

After the update:

1. Compare the kernel version and configuration with the saved ones:

   ```sh
   sysctl -n kern.osreldate | cmp -s - /root/osreldate.before && echo "version unchanged"
   sysctl -n kern.conftxt | cmp -s - /root/conftxt.before && echo "configuration unchanged"
   ```

   If either changed, build the module again (from the matching FreeBSD commit
   if the version changed) and install it with `install` and `kldxref` as in
   step 2 of "Installing on the firewall".

   If both are unchanged, a rebuild would use the same source and
   configuration and give the same module. That does not prove that the new
   kernel is compatible: Netgate can change its kernel without changing
   either value. Try the module on a test firewall with the new pfSense
   release before you turn it on again in production.

2. Stop IPsec, then load the module once by hand and check its self-tests:

   ```sh
   kldload /boot/modules/libwolfssl.ko
   dmesg | grep libwolf0 | tail -3
   kldunload libwolfssl.ko
   ```

3. Turn it on again, change `net.inet.ipsec.crypto_support` back to
   `16777216`, and reboot:

   ```sh
   sed -i '' 's/^#libwolfssl_load=/libwolfssl_load=/' /boot/loader.conf.local
   ```

If the firewall does not boot with the module, pause the boot menu with the
space bar, choose "Escape to loader prompt" and type `disable-module
libwolfssl` and then `boot`. This skips the module for one boot.

To remove the module for good, delete its line from `loader.conf.local`,
delete `/boot/modules/libwolfssl.ko`, run `kldxref /boot/modules`, delete the
tunable, and reboot.

## Performance

One TCP stream (iperf3) over hand-keyed AES-GCM transport-mode ESP, on a
pfSense CE 2.9.0 VM with 2 vCPUs on an Intel Core i5-9500T host. Medians of
several runs, in Mbit/s:

| ESP encryption by | Encrypt | Decrypt |
|---|---|---|
| wolfSSL module, with the changes above | 1430 | 860 |
| FreeBSD `aesni.ko` | 1580 | 910 |
| FreeBSD cryptosoft | 545 | 486 |
| wolfSSL module, without the changes (C AES) | 335 | 323 |

Decrypt runs land near 900 or near 1,200 Mbit/s for both AES-NI drivers, so
compare medians rather than single runs. These numbers compare drivers; they
are not a sizing figure for other hardware.

## Limitations

- The driver supports AES-GCM, which has its own integrity check. It supports
  AES-CBC only without integrity, so ESP with AES-CBC and HMAC is not
  supported, and neither are AH and AES-GMAC. With the tunable set, those
  tunnels do not come up. IPComp also stops working with the tunable, because
  only FreeBSD's software crypto implements it.
- Only the ESP packet crypto runs in the kernel module. Key exchange (IKE)
  runs in strongSwan, which uses OpenSSL on pfSense.
- Tested on pfSense CE 2.9.0 (amd64) only. Not tested on pfSense Plus or on
  arm64.
