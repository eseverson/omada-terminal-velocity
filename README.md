# Omada Terminal Velocity

Install OpenWrt on a TP-Link Omada switch from its stock firmware, without opening the case: take the root shell that the Omada controller's **Terminal** gives you, and jump straight from the running stock kernel into an OpenWrt kernel in RAM.

Tested on the TP-Link TL-SG2210MP v1 (8x 1G PoE+, 2x SFP, RTL8380M). Other RTL838x Omada switches run the same firmware and should work the same way, untested; see [Other models](#other-models).

OpenWrt supports the SG2210MP v1 since 2026-12-26 ([openwrt/openwrt#27635](https://github.com/openwrt/openwrt/pull/27635)). It is on the main branch, so in snapshot builds made after that date, but not in a release yet. Hardware details, recovery, and what does and doesn't work are on its [OpenWrt wiki page](https://openwrt.org/toh/tp-link/tl-sg2210mp_v1).

## Security findings

The Terminal root shell is not the only problem in this firmware. The full write-up is in [`docs/findings.md`](docs/findings.md), with the proof of concept in [`poc/`](poc/):

1. The Omada controller's device-facing TLS identity (certificate and private key) is the same in every install, unlocked by the hardcoded passwords `smbSDN415` and `sNetty` (CVE-2025-15628, public since August 2026). The certificate chain and key are in [`poc/`](poc/).
2. The controller's Terminal makes the switch run `rtty … -f root` against an empty root password: an unauthenticated root shell.
3. The switch's ECSP certificate check accepts expired and not-yet-valid certificates.
4. The Terminal `token` reaches `system()` unquoted: command injection from whoever plays controller.
5. The CLI has a hardcoded debug password, `DebugPassword26508183`, which gives access level 30.
6. The level-40 `debug shell authorized` challenge uses a 128-bit RSA key: modulus `0xcb0568da548cb0cb4532d6438e10d5a7` = 15976766420956698167 × 16890862905973195793.
7. Every unit ships the same HTTPS private key (`usrImage/data/ca.key`).

Issues 1-4 were reported to TP-Link on 2026-12-16; TP-Link answered that the products are end of life. Issues 5-7 are first published here. The timeline, the affected-model analysis and further observations (including the unpatched CVE-2026-1668 in 1.0.9) are in the write-up. More detail: [`docs/cli-debug.md`](docs/cli-debug.md) for the CLI access levels, [`docs/hardware-and-shell-routes.md`](docs/hardware-and-shell-routes.md) for the board's GPIO map and every shell route that was checked.

**This replaces the stock firmware.** Read the whole page first, and keep the flash backup from step 4. Going back to stock needs it.

## Why this needs a helper

- The stock web upgrade only accepts TP-Link-signed images.
- The bootloader ignores `bootcmd` and always boots the kernel in the `sys` partition, so there is no u-boot prompt to load an image from.
- Its TFTP recovery only runs when the kernel in flash fails its CRC check, which needs the serial console or a hardware trick.

The way in is a root shell on the running stock firmware. From there, `chainboot` (in `src/`) loads an OpenWrt initramfs image into RAM and jumps to it, the way u-boot's `bootm` would. Nothing is written to flash until you run `sysupgrade` from the OpenWrt that comes up.

## What you need

- The switch on stock firmware. This was done on firmware 1.0.9 Build 20240115.
- An Omada Software Controller, 5.9 or later. It's a free download from TP-Link, and community Docker images exist. The switch must be adopted by it.
- A Linux PC on the same LAN, with an HTTP server for two files (`python3 -m http.server` is enough) and SSH/SCP.
- Two OpenWrt images for `tplink_sg2210mp-v1`: `…-initramfs-kernel.bin` and `…-squashfs-sysupgrade.bin`. Download them from the [realtek/rtl838x snapshots](https://downloads.openwrt.org/snapshots/targets/realtek/rtl838x/). If they aren't listed, that snapshot was built before support was merged: wait for the next one, or build OpenWrt's main branch yourself (target realtek, subtarget rtl838x, profile TP-Link SG2210MP v1).
- `chainboot`, built from `src/` (below).

## Building chainboot

It is a small static MIPS binary. Build it with the toolchain of an OpenWrt realtek/rtl838x build tree:

```sh
cd src
make CROSS=/path/to/openwrt/staging_dir/toolchain-mips_24kc_gcc-*_musl/bin/mips-openwrt-linux-musl-
```

This builds the boot stub (`stub.S`, position independent), embeds it as `stub.h` (needs `xxd` on the build host), and links `chainboot`.

## Installing

### 1. Terminal: a root shell on the stock firmware

Adopt the switch in the Omada controller, then open **Network Tools > Terminal** for the switch. That terminal is a root BusyBox shell on the switch: the controller tells the switch to start an `rtty` client logged in as root.

Without a browser, [`poc/poc.sh`](poc/poc.sh) opens the same session through the controller API and takes it over with your own `rttys`, using the controller identity from issue 1 (see [`poc/README.md`](poc/README.md)).

The switch's BusyBox has more applets than are linked in `/bin`. Call them as `busybox wget`, `busybox md5sum` and so on.

### 2. Copy chainboot and the initramfs to the switch

On the PC, in a directory with `chainboot` and the initramfs image:

```sh
python3 -m http.server 8000
```

In the switch's terminal:

```sh
cd /tmp
busybox wget http://<pc-ip>:8000/chainboot
busybox wget -O initramfs.bin http://<pc-ip>:8000/openwrt-realtek-rtl838x-tplink_sg2210mp-v1-initramfs-kernel.bin
chmod +x chainboot
busybox md5sum chainboot initramfs.bin
```

Compare the checksums with the PC's copies.

### 3. Velocity: jump into OpenWrt

`chainboot` hooks the stock kernel's `sys_uselib` syscall, which nothing on the switch uses. Find its address:

```sh
grep -w sys_uselib /proc/kallsyms
```

On firmware 1.0.9 it is `80073980`. Do a dry run first. It prepares everything, verifies it, and changes nothing outside its own process:

```sh
./chainboot /tmp/initramfs.bin 80073980
```

If that reports no errors, run it for real:

```sh
./chainboot /tmp/initramfs.bin 80073980 --go
```

The terminal session dies, because the stock system is gone. PoE stays on. About a minute later OpenWrt answers on **192.168.1.1**: give the PC a static address in 192.168.1.0/24 and connect it to any copper port. If nothing answers after a few minutes, power-cycle the switch. Stock firmware is still in flash and boots normally.

### 4. Back up the flash

Flash is still untouched at this point. OpenWrt names the partitions differently from stock: `firmware` covers stock's `sys`, `usrimg1` and `usrimg2` in one piece. Save all five from the OpenWrt in RAM:

```sh
ssh root@192.168.1.1 cat /proc/mtd
for p in u-boot u-boot-env firmware usrappfs para; do
	n=$(ssh root@192.168.1.1 "grep '\"$p\"' /proc/mtd | cut -d: -f1")
	ssh root@192.168.1.1 "cat /dev/$n" > $p.bin
	echo "$p: $(ssh root@192.168.1.1 "md5sum < /dev/$n" | cut -d' ' -f1) $(md5sum < $p.bin | cut -d' ' -f1)"
done
```

Each line should show the same checksum twice. Keep these files. `para` holds the switch's MAC address.

### 5. Install

```sh
scp -O openwrt-realtek-rtl838x-tplink_sg2210mp-v1-squashfs-sysupgrade.bin root@192.168.1.1:/tmp/sysupgrade.bin
ssh root@192.168.1.1 'sysupgrade -T /tmp/sysupgrade.bin && sysupgrade -n /tmp/sysupgrade.bin'
```

The switch reboots into OpenWrt from flash. The first boot takes about two minutes. It comes up on 192.168.1.1 with default settings. PoE devices lose power during the reboot.

`sysupgrade` overwrites stock's `sys`, `usrimg1` and `usrimg2` (OpenWrt's `firmware` partition), and changes the u-boot environment so that it matches OpenWrt's partition layout. It also sets the console speed: 38400 baud before, 115200 after.

## Going back to stock

Not tested yet. From OpenWrt, write back the two partitions that changed, then reboot:

```sh
scp -O u-boot-env.bin firmware.bin root@192.168.1.1:/tmp/
ssh root@192.168.1.1 'mtd write /tmp/u-boot-env.bin u-boot-env && mtd write /tmp/firmware.bin firmware && reboot'
```

## Recovery

If OpenWrt in flash doesn't boot, the bootloader's TFTP recovery loads `uImage.img` (at most 6 MiB, so the initramfs image fits) from a TFTP server at 192.168.0.146. It only does that when the kernel in `sys` fails its CRC check. Getting there needs the case open: the serial console (38400 baud under the stock bootloader), or briefly grounding the SPI flash clock during boot to force a bad read, as described for the SG2008P v3 in OpenWrt.

## How chainboot works

- It reads the uImage and checks that it is an uncompressed image loading at 0x80100000, which is what OpenWrt's `rt-loader` images are.
- It copies the payload into its own memory, locks it, and finds the physical address of every page through `/proc/self/pagemap`. The pages it uses avoid the copy destination and 0x07e00000-0x07efffff, the stock kernel's NIC descriptor and DMA area. Writing there kills the stock CPU's networking.
- It writes the stub, a header and the page lists through the normal mapping and flushes them to DRAM with `cacheflush()`.
- With `--go`, it writes a 16-byte jump to the stub over the start of `sys_uselib` through `/dev/mem`, and calls `uselib`. That's the only write to a fixed address.
- The stub runs in kernel mode, uncached. It turns interrupts off and stops the CPU port's DMA, as OpenWrt's ethernet driver does on shutdown. It then copies the payload to 0x80100000, cleans the caches and jumps there, as `bootm` would.

`dev/` has the tools used to develop it:

- `emu.py` runs the stub, rt-loader and the early kernel in Unicorn, from the state `chainboot --go` leaves behind.
- `uemu.py` runs the stock bootloader from a flash dump, against a post-sysupgrade flash image.
- `imgsize.py` prints uImage header fields and checks a gzip kernel against the bootloader's 8 MiB decompression limit.

## Other models

TP-Link builds one firmware tree for most of the Omada SG2000 line: firmware 1.0.9 for the SG2210MP carries 25 board profiles in the same image, and the code that runs the Terminal's root shell is shared by all of them. Other models are expected to behave the same, but only the SG2210MP v1 has been tried. `chainboot` itself depends on the SoC and the image format, not the model:

- **RTL838x switches**, for example the SG2008P v3 and SG2210P v3, should work, with two checks:
  - Look up `sys_uselib` in that model's `/proc/kallsyms`.
  - `chainboot` needs an initramfs image in the rt-loader format: an uncompressed uImage loading at 0x80100000. OpenWrt builds that only for devices whose image recipe uses `$(Device/uimage-rt-loader)`. For other models, add that line to the model's entry in `target/linux/realtek/image/rtl838x.mk` and build your own image. `chainboot` refuses any other format.
- **RTL839x and newer switches**, for example the SG2452P, are not supported. Their stock NIC uses a different memory area, which the stub would have to stay clear of.

If you try another model, please open an issue with the model, hardware and firmware version, and what happened.

## Status

Done on one unit, firmware 1.0.9:

- **Tested:** chainboot from a root shell on stock, the initramfs coming up, and sysupgrade to flash.
- **Not yet tried:**
  - the controller's browser Terminal for step 1 (the root shell was opened through the same controller feature, but driven differently);
  - the backup loop in step 4 from the initramfs (it was checked on the installed OpenWrt, and this unit's flash was backed up from stock);
  - going back to stock.

Reports from other units and firmware versions are welcome.

## License

MIT, see `LICENSE`. `poc/real.chain` and `poc/real.key` are TP-Link's, extracted from its controller software, and are not covered by that license.
