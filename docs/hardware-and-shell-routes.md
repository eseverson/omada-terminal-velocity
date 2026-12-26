# TL-SG2210MP v1: hardware map for the OpenWrt DTS, and authenticated routes to a shell

Firmware 1.0.9 Build 20240115 Rel.72847, static analysis only (2026-12-14, nothing sent to the switch). Written while porting OpenWrt to the switch, before any shell on it existed; the shell route in section 7 was later confirmed (see [findings.md](findings.md)). Builds on [cli-debug.md](cli-debug.md). Addresses are vaddrs in `usrImage/app/sbin/core` unless another binary is named. Tools: radare2 6.2.2 + r2ghidra, capstone, pyelftools.

## TL;DR

- **The SG2210MP v1 does not use XS2184 PoE controllers. It uses 2x TI TPS23861 at I2C 0x20 and 0x28 on one bit-banged bus, SCL = gpio0 0, SDA = gpio0 1: exactly the SG2210P v3 PoE design that is already in OpenWrt.** The earlier XS2184 assumption came from the presence of `adPoeChipInit_xs2184` in the universal `core`; the per-model selector shows XS2184 is only used by the SG2210MP v3, SG2428P v4 and SL2428P v5.
- The v1 board is close to the SG2210P v3. Differences: the reset key moved to gpio0 13 (where the 2210P has its power LED), gpio0 2 is an LED-mode key, the watchdog kick is gpio0 4 instead of 11, gpio0 10/11 are SFP tx-disable, gpio0 5 is PoE reset, gpio0 12 is a fan-fault input, and the copper ports are numbered the other way round (front port 1 = switch port 8). The RTL8231 is not used by userspace on this model.
- **The best candidate for a shell without serial is the Omada controller's Terminal feature.** The firmware's ECS handler `imi_ecsSysTerminal` (0xd8a51c, `system()` at 0xd8a8c4/0xd8a930) runs `rtty -I <mac> -h <controller-ip> -p <port> -t <token> -i <hb> [-s] -f root &`, and `rtty -f root` skips login, so it gives a root Linux shell. `/usr/bin/rtty` is in the initramfs. Re-adopting the switch into an Omada controller v5.9 or later and opening Tools > Terminal should give root. Confirmed later: controller 5.15.24.19 offers Terminal for this model and it gives root (see [findings.md](findings.md)).
- Firmware-upgrade verification has no bypass found. Every upgrade path (CLI, TFTP, web, ECS, auto-install) goes through `swFirmwareUpgrade` → `firmwareRsaSignVerify`: RSA-1024 with a hardcoded key over the MD5 of everything but the last 128 bytes, checked before the flash write.

## 1. How the model is selected (method, so the rest can be checked)

- `/etc/wdog` (initramfs) reads the 32-hex productId from flash and looks it up in `/etc/productId_map.json`. The 1.0.9 entry is `4F3EB82555998A2A9E4B42F4251FDE31` → `OS_8G_150W`. `usrImage/data/switch_OS_8G_150W.tp` says `DEV_MODEL_NAME=TL-SG2210MP`, `HARD_VERSION=0x55aa0100` (v1.0), `SOFT_VERSION=0x010009`, `COMBO_PLATFORM_INFO=20`, `POE_POWER_LIMIT=1500`, `POE_PORT_NUM=8`, `SYS_RESET_BUTTON=1`. **This model is combo id 20 (0x14).**
- `libservice.so.0`: `getGlobalConfig` (0x4ba08) stores `COMBO_PLATFORM_INFO` into `gComboInfoFromPlatform`, which `getComboInfo` returns. `core` switches on it everywhere. The `/etc/wdog` board table also carries id 0x14 for `OS_8G_150W`.
- Calibration: the same tables for combo 28 (`TL_SG2210P`, sw 3.20.10 = the SG2210P v3) reproduce every GPIO in OpenWrt's `rtl8380_tplink_sg2210p-v3.dts`/`rtl8380_tplink_sg2xxx.dtsi`: reset gpio0 2, gpio-restart gpio0 3, power LED gpio0 13, I2C gpio0 0/1, TPS23861 0x20/0x28, watchdog kick gpio0 11 + enable gpio0 14, port 1 = switch port 15. That confirms the encoding: a SoC GPIO id `(port<<16)|pin` maps to OpenWrt `gpio0` line `port*8 + pin` (A0 = 0 … B5 = 13).

## 2. Board GPIO table (`g_admisc_info`)

`adMiscInit` (0x4f814c) picks a per-model struct via a jump table on combo id (table at 0xe4940c, gp = 0xf21910). For combo 20 it is **0xe4bf9c** (`TPLINK_OS_8G_150W`). Layout: GPIO records at struct+0x42+8*idx: `{idx, type, port, pin, dir_in, dir_out, level_on, level_off}`. Type 1 = SoC GPIO (`drv_gpio_*`, id `port<<16|pin`), 2 = RTL8231 pin (`drv_extGpio_*`), 3 = port-LED entity in software mode (`rtk_led_portLedEntitySwCtrl*`, on = mode 7, off = mode 0), 4 = PHY fiber tx-disable pin. `adGpioCommonSet(idx, v)` (0x4f485c) drives `level_on` for v != 0 and `level_off` for v == 0. `adGpioCommonGet` returns 0 when the raw level equals `level_off`. Role bytes sit at struct+0x241..0x25b, and the SFP table at +0x2c0.

| role (struct offset, user) | record | signal | OpenWrt | polarity (from levels) | confidence |
|---|---|---|---|---|---|
| system LED (0x242, `adSysLedSet`) | idx1 | LED entity port 19 / 0 | none (LED engine) | on = lit | verified |
| reset/factory key (0x243, `adSysFactoryDefaultPressed` 0x4f65b8) | idx2 | SoC B5 | **gpio0 13** | pressed = low | verified |
| reboot hook (0x244, `adSystemRebootPre` → `drv_reboot_gpio_hook_init`; driven 1 at init) | idx3 | SoC A3 | **gpio0 3** | idle high, reset = low | verified (same as 2210P gpio-restart) |
| fan fault input (0x248, `adPoeGetFanStatus` 0x4f44ac) | idx11 | SoC B4 | **gpio0 12** | high = fault | inferred meaning |
| fan LED ok / fail (0x249 / 0x24a, `adPoeUpdateFanLed`) | idx12 / idx13 | LED entity port 18 / 0 and 18 / 1 | none | | verified |
| LED-mode key (0x24b, `LedModeKeyScanTask` 0x4f5750) | idx6 | SoC A2 | **gpio0 2** | pressed = low | verified |
| speed-mode / PoE-mode LEDs (0x24c / 0x24d, `adLedToPoeMode`) | idx7 / idx8 | LED entity port 16 / 1 and 16 / 0 | none | | verified |
| PoE-Max LED (0x24e) | idx9 | LED entity port 17 / 1 | none | | verified |
| PoE controller reset (0x24f, `adPoeChipReset` 0x4f6440: assert 0.5 s, release, wait 2 s) | idx10 | SoC A5 | **gpio0 5** | reset = low, run = high | verified (SG2008P v3 DTS hogs the same pin high as "poe-enable") |
| power LED (0x250) | 0 | none | delete the dtsi's gpio0 13 LED | | verified |
| fan speed (0x259; 0x25a/0x25b = 0, a single line) | idx14 | LED entity port 17 / 0 | none (LED engine) | see section 4 | verified line, inferred meaning |
| SFP port 9 tx-disable (+0x2c2, `adSFPEnable`) | idx4 | SoC B3 | **gpio0 11** | high = TX off | verified |
| SFP port 10 tx-disable (+0x2c6) | idx5 | SoC B2 | **gpio0 10** | high = TX off | verified |
| SFP LOS (+0x2c3/+0x2c7) | 0 | none (link status comes from the SerDes) | | | verified absent |

The 2210P v3 table (combo 28, 0xe4c818), for contrast: sys LED port 16/0, reset A2, reboot A3, power LED B5, PoE-Max LED 16/1, PoE reset LED 16/2, SFP tx-disable on LED entities 26/2 and 24/2, no fan.

**RTL8231:** `adMiscRTL8231Init` (0x4f3e44) only calls `drv_extgpio_rtl8231_init` for combos 9, 14, 22, 31, 34, 44, 48, 52, 57, 60, 72. Combo 20 is not in that list, and no combo-20 record has type 2. This fits the live result `debug show rtl8231` → "Debug information not exist". Whether an RTL8231 is fitted as a serial-LED shift register is unknown; nothing in userspace talks to it. The "PoE I2C via RTL8231" in the recon note is wrong for v1.

**Hardware watchdog** (`/etc/wdog`, board table at 0x41e580, entry for `OS_8G_150W` at 0x41e120): enable = SoC B6 (**gpio0 14**, driven low), kick = SoC A4 (**gpio0 4**), toggled every 500 ms via `/dev/rtcore`. The SG2210MP v2/v3/v4 use the same pins. The SG2210P/SG2008P family uses B6 + B3 (gpio0 11), which is what the dtsi has. Verified.

## 3. PoE

- **Chip type:** `getPseTypeInfo` (0x4f987c) returns 3 (XS2184) only for combos 48, 52, 54; 2 (TPS2388x) for 41, 42, 44, 45; 4 (MP3924) for some others. **Combo 20 gives 0 → the `_2386x` (TPS23861) driver set** (`adPoeInit` 0x4f9938 installs `adPoeChipInit_2386x` 0x503630 etc. into `tiLib`). Verified.
- **Bus:** `adPoeBusInit` (0x4f37a8) → `drv_gpio_i2c_ioctl(0,3,0)`, `(0,4,1)`, `(0,1,0)`. In `rtcore.ko`, `drv_gpio_i2c_ioctl` cmd 3 = `setI2C_SCL_ID`, cmd 4 = `setI2C_SDA_ID`, cmd 1 = `i2c_gpio_init` (jump table `.rodata+0x2a8`). So **one bus, SCL = gpio0 0, SDA = gpio0 1**, bit-banged on SoC GPIO, not on the RTL8231. Verified.
- **Addresses:** the combo-20 address array (`adPoeInit` jump table at 0xe50244 → 0xeec514) is `{0x20, 0x28}`, the same as combo 28 and the `rtcore.ko` `pseAddr` default. Chip index = (PoE port − 1) / 4. Verified.
- **Port → channel** (`fcn.004f94d4`, default branch for combo 20): front port N → chip (N−1)/4 (0x20 for 1–4, 0x28 for 5–8), channel ((N−1) mod 4) + 1. Straight, not reversed (the 2210P v3 is reversed). Verified.
- **Address self-heal:** `adPoeChipInit_2386x` reads `/tplink/usrapp/data/i2cAddr.cfg` and calls `adPoeCheckAddr` (0x4fcc10), which reads TPS23861 reg 0x11 on each chip and compares with 0x20/0x28. On a mismatch it calls `fcn.004fc468` → `rtcore` `tps23861_saddr_program`, which writes through the broadcast address 0x30 (`0xaa,0x20`, then `0x11,addr` per chip), followed by a PoE reset. So on some units the chips may need address programming after a reset. The 2210P v3 works upstream without it, so treat this as a fallback to know about, not a blocker. Verified code, inferred relevance.
- **Init sequence** written to each chip (`adPoeChipInit_2386x`; table at 0xe5046c used because `POE_POWER_LIMIT_PER_PORT=300` ≠ 0x9a): `12=aa 13=0f 14=ff 17=00 40=f0 21=55 2a=66 2b=66 15=00`, with 100 ms between writes. The 15.4 W table (0xe50458) differs only in `40=00 21=00 2a=33 2b=33`. Under OpenWrt the in-tree `tps23861` hwmon driver only reads. Whether ports power up on their own depends on the chip defaults, so this sequence is what a userspace init (or `i2cset`) would replicate. The current-scaling function has no per-model branch, so the 2210P's `shunt-resistor-micro-ohms = <255000>` should apply (inferred).
- XS2184 register notes apply to the v3, not the v1. **The `xs2184-tsw202` package is not needed.**
- Other PoE entry points in `core` (1.0.9 dynsym): `adPoeChipInit_xs2184` 0x50331c (not reached on combo 20), `adPoeRegWriteByAddr` 0x4fc80c, `adPoeSetPowerFanSpeed` 0x4f5a08 (section 4).

## 4. Fan

- Single control line = LED entity port 17 / 0 (on = drive 1, off = drive 0). `adPoeSetPowerFanSpeed` (0x4f5a08): level L writes bit0 of byte `struct+0x261+12*L` to it (level 0 → 1, level 1 → 0). The level count = `*(0xe49520 + 4*struct[0x258])` = 2. At boot `adPoeBoardInit` sets level count/2 = 1 (line 0), and the first few update cycles keep it at ≥ 1.
- `adPoeUpdatePowerFanSpeed` (0x4f5ad8): hysteresis from `struct+0x264/0x268 + 12*L`: go to level 1 when PoE draw > 100×10, back to 0 when < 90×10. If the draw is in 0.1 W (as `POE_POWER_LIMIT=1500`), that is **fast above 100 W, slow below 90 W**. Inferred: line 0 = full speed, 1 = low speed, so the boot default and a dead driver both fail safe to full speed. Units and line meaning are inferred.
- `debug fan` / `adFanDebugSpeedSet` are stubs. `support_fan:false` in Omada fits a firmware-autonomous fan.
- **Port to OpenWrt:** the fan line and the sys/fan/PoE-Max/mode LEDs are port-LED entities of virtual ports 16–19 in LED software-control mode (`LED_SW_P_EN_CTRL`/`LED_SW_P_CTRL` regs, `dal_maple_led_portLedEntitySwCtrl*` at 0x58df54..), not GPIO lines. OpenWrt's realtek target had no driver for that when this was written; a GPIO driver for the RTL838x LED engine has since been written for the port and is pending upstream LED work (openwrt/openwrt#25341). The physical wiring (shift register vs RTL8231 LED mode) needs the board or serial to confirm.

## 5. Ports and SFP

- `adapter_uport_to_devport` (0x4e9bd4, jump table at 0xe48bd0, combo 20 → 0x4e9cb8): front port N (1–8) → switch port **N+7** (port 1 = 8 … port 8 = 15), port 9 → **24**, port 10 → **26**. The 2210P v3 (0x4e9c88) is 1 → 15 … 8 → 8, 9 → 26, 10 → 24, which matches the in-tree DTS. Verified.
- SFP EEPROM/DDM (`adSfpEepromInfoGet` 0xe31afc) only has GPIO-I2C pin sets for combos 5, 11, 19, 32. **Combo 20 returns 1 (no DDM)**, so stock never reads the SFP EEPROM on v1 and the SFP I2C, MOD-DEF0 and LOS pins are not in the firmware. Wiring an `sfp` node needs the board. (The submitted port uses `managed = "in-band-status"` on both SFP ports, so link follows the SerDes.)

## 6. Proposed DTS delta

Historical: this is the first draft. The device tree that was merged is [`rtl8380_tplink_sg2210mp-v1.dts`](https://github.com/openwrt/openwrt/blob/main/target/linux/realtek/dts/rtl8380_tplink_sg2210mp-v1.dts) in OpenWrt ([openwrt/openwrt#27635](https://github.com/openwrt/openwrt/pull/27635)).

New file `target/linux/realtek/dts/rtl8380_tplink_sg2210mp-v1.dts`. The TPS23861 nodes, the I2C bus, gpio-restart, the watchdog enable hog, the flash layout and the PHYs come unchanged from `rtl8380_tplink_sg2xxx.dtsi`. Fan and system LEDs are left out (section 4). Not compiled yet: check that dtc accepts the alias/LED deletions.

```dts
// SPDX-License-Identifier: GPL-2.0-or-later

#include "rtl8380_tplink_sg2xxx.dtsi"

/ {
	compatible = "tplink,sg2210mp-v1", "realtek,rtl838x-soc";
	model = "TP-Link SG2210MP v1";

	/* v1 has no GPIO power LED: gpio0 13 is the reset key here */
	aliases {
		/delete-property/ led-boot;
		/delete-property/ led-failsafe;
		/delete-property/ led-running;
		/delete-property/ led-upgrade;
	};

	leds {
		/delete-node/ led-0;
	};

	keys {
		reset {
			gpios = <&gpio0 13 GPIO_ACTIVE_LOW>;
		};

		led-mode {
			label = "led-mode";
			gpios = <&gpio0 2 GPIO_ACTIVE_LOW>;
			linux,code = <BTN_0>;
		};

		fan-fault {
			label = "fan-fault";
			gpios = <&gpio0 12 GPIO_ACTIVE_HIGH>;
			linux,code = <BTN_1>;
		};
	};

	/* SGM706-style external watchdog: kick moved from gpio0 11 to gpio0 4 */
	watchdog {
		gpios = <&gpio0 4 GPIO_ACTIVE_HIGH>;
	};
};

&gpio0 {
	poe-reset {
		gpio-hog;
		gpios = <5 GPIO_ACTIVE_LOW>;
		output-low;		/* deasserted: pin driven high, PSEs running */
		line-name = "poe-reset";
	};

	sfp1-tx-disable {
		gpio-hog;
		gpios = <11 GPIO_ACTIVE_HIGH>;
		output-low;
		line-name = "sfp1-tx-disable";
	};

	sfp2-tx-disable {
		gpio-hog;
		gpios = <10 GPIO_ACTIVE_HIGH>;
		output-low;
		line-name = "sfp2-tx-disable";
	};
};

/* front port N = switch port N+7 (reverse of the SG2210P v3) */
&port8  { label = SWITCH_PORT_LABEL(1); };
&port9  { label = SWITCH_PORT_LABEL(2); };
&port10 { label = SWITCH_PORT_LABEL(3); };
&port11 { label = SWITCH_PORT_LABEL(4); };
&port12 { label = SWITCH_PORT_LABEL(5); };
&port13 { label = SWITCH_PORT_LABEL(6); };
&port14 { label = SWITCH_PORT_LABEL(7); };
&port15 { label = SWITCH_PORT_LABEL(8); };
/* port24 = front 9 (lan9), port26 = front 10 (lan10): dtsi labels already match */
```

Image recipe: copy `Device/tplink_sg2210p-v3` in `image/rtl838x.mk` (same flash layout, same `firmware` partition) to `Device/tplink_sg2210mp-v1`, with `DEVICE_MODEL := SG2210MP`, `DEVICE_VARIANT := v1` and `DEVICE_PACKAGES := kmod-hwmon-tps23861`. PoE userspace = whatever the SG2210P v3 uses, plus the init sequence from section 3 if ports stay off. Notes on the delta:
- `poe-reset`: as an active-low hog, `output-low` = deasserted = physical high, the same physical level as SG2008P v3's `poe-enable` hog. Keep the PoE chips out of reset from the very first boot: if this line ever goes low, every AP loses power.
- The watchdog-enable hog (gpio0 14, from the dtsi) is unchanged: stock drives B6 physically low. The upstream hog (`GPIO_ACTIVE_LOW`, `output-low`) drives it high. That is upstream's tested choice for the identical SG2210P wiring. Worth a look on the bench if the box reboots about 1.6 s after the kernel takes over (that would mean the watchdog runs but isn't kicked).

## 7. Authenticated routes to a shell, ranked

`system()` callers were enumerated across `core`, `cli_server`, `httpd`, `ecs`, the daemons and every `usrImage/lib` library (a MIPS GOT-slot scan). `httpd` imports neither `system` nor `popen`: web handlers run in `core` (`imi_http_*`). In `core` only `imi_ecsSysTerminal` builds a command from external input. The rest use fixed strings or internal ints (`swMergeDNS46`, `get_pkt_statistics`, `imi_cli_showTopThread`, `swCloud*`, `swClientInit`, `usrAppInit`, `pal_sysctl_*` with internal sysctl names).

### 1. Omada controller Terminal → rtty root shell (best; vendor feature, not an exploit)

- **Where:** `ecs` `ecsSysTerminalFuncReg` registers config key `terminalSetting` → `ecsSysTerminal` → IMI `imi_ecsSysTerminal` in `core` (system at 0xd8a8c4 / 0xd8a930). JSON `terminalSetting: {enable, token, port, heartbeatFrequency, SSL:{enable}}`. The host is the IP of the ECS session (the controller, session +0x158). Command: `rtty -I <mac> -h <controller-ip> -p <port> -t <token> -i <hb> [-s] -f root &`. `-f root` = "skip a second login authentication" (`login -f root`), and `/etc/shadow` has an empty root password anyway. `/usr/bin/rtty` and `/bin/login` (busybox) are in the initramfs. `enable:false` runs `kill -9` on rtty.
- **How to try it:** start the Omada Software Controller (v5.9 or later; 5.15.24 was in use), re-adopt the switch, then Tools > Terminal (or the device's Terminal action) and pick the switch. Expected: a `#` prompt that is BusyBox `/bin/sh` as root, not the TP-Link CLI. First command: `cat /proc/mtd; dmesg | head -50`.
- **Yields:** a Linux root shell. From there, full flash backup (`dd if=/dev/mtdN`, or `cat /dev/mtdblockN` piped over `nc`/`tftp`), `i2cdetect`-free PoE checks through `/dev/rtcore`, and `fw_printenv` (present, `/etc/fw_env.config` = `/dev/mtd1 0x0 0x20000 0x10000`). `flash_erase`/`mtd_debug` are present too. The install in the [README](../README.md) avoids writing flash from stock altogether: it boots OpenWrt in RAM first and flashes from there.
- **Confidence:** firmware side verified in disassembly; controller side confirmed on 5.15.24.19 with this switch (ECS version 2.2.0).
- **Risk:** adopting pushes the controller's site config (VLANs, port profiles, PoE). Use a fresh site with defaults (PoE on), because a profile with PoE off would drop the APs. Adoption can reprovision ports briefly. No flash write beyond the config. Secondary: `token` is pasted unquoted into `system()`, so a controller that sends `x;telnetd -l /bin/sh -p 2323;` would also get a shell. That needs a modified controller and isn't needed if Terminal works.

### 2. CLI `telnet <host>` (checked, not exploitable)

`wmcli_telnet` → `async_system` (`cli_server` 0x52a6dc): `snprintf("busybox telnet %s %d", remote_host, port); system()`. But `remote_host` (param entry 0x5b960c) uses typeinfo 0x5beea0 "IP address", so the RCC parser rejects anything but an address before the handler runs. Inferred safe (parser not traced byte by byte).

### 3. Firmware upgrade (no bypass found)

`swFirmwareUpgrade` (0xd5f060) → `firmwareRsaSignVerify` (0xd94b7c): MD5 over `len-128` bytes, then `rsaVerifySignByBase64EncodePublicKeyBlob` with a hardcoded MS PUBLICKEYBLOB (`BgIAAACkAABSU0Ex…`, RSA1, 1024-bit, e = 65537) against the trailing 128 bytes. Only on success does it call `sysUpgradeFirmware` (0xd5f6d4), and that has no other caller. All front ends go through it: `imi_cli_Upgrade`(+IPv6), `swSysTftpFirmwareUpgrade`(+IPv6), `httpUpgradeTask`, `imi_http_FirmwareUpdateTempRpmHtm`, `imi_ecsFirmwareUpgrade`, auto-install. `tddp_cmd_setBackupImage`/`boot application` only pick which signed image boots. The signature covers the encrypted file as uploaded, so header fields can't be changed. A forgery would need an MD5 second preimage against a TP-Link-signed image, which isn't feasible. Separately, `checkRsaSign` (0xd949e4, from `usrAppInit`) checks a flash "security code" against a key stored in flash: an anti-clone check, not image verification.

### 4. Level-40 debug commands (read-only use)

From the earlier note, confirmed here: `mem-show`, `if-show`, `inet-show`, `arp-show` are stubs in `cli_server`, and `mac-reg`/`phy`/`fan` end in 8-byte `return 0` stubs in `core`. None can read GPIO, RTL8231 or LED registers. `debug show rtl8231` → "not exist" fits section 2. Nothing new to try.

### Not exploitable as far as checked

- Cert/key import and SSH key import write to fixed temp paths (`/tplink/exe/data/ca_temp.crt`, `ca_temp.key`, `ssh1_key_temp`, `ssh2_key_temp`). Config backup/restore uses fixed files (`/tplink/usrapp/conf/config.tp`, `/tplink/exe/data/cfg_mem.tmp`). No user-controlled path reaches `fopen` on these flows (inferred from strings and call sites; not traced byte by byte).
- The CVE-2026-1668 pre-auth overflow stays out of scope.

## 8. Correction to earlier notes

- [cli-debug.md](cli-debug.md) says "there is no `diag` binary in the image". That is wrong for the initramfs: `/bin/diag` (Realtek SDK diag shell) is in the kernel's built-in initramfs. The `rtk` command is still level 55 and unreachable, so the conclusion stands.
- Earlier notes assumed "PoE controllers: 2x XS2184 … via RTL8231": wrong for v1. See section 3.
- Initramfs facts useful for the port: root has no password in `/etc/shadow`, the console getty is commented out in `/etc/inittab` (serial gives only kernel/u-boot output unless u-boot is interrupted), and `/etc/start_system.sh` mounts the app squashfs from mtd3/mtd4 according to which partition is named `usrimg2@main` in `/proc/mtd`.

## 9. What still needs the board or a shell

- SFP I2C (SDA/SCL), MOD-DEF0 and LOS lines: not in firmware for v1. Trace them on the board, or probe from a root shell.
- What drives the port-LED entities of virtual ports 16–19 (fan line, sys/fan/PoE-Max/mode LEDs), and the real meaning of the fan line (1 = slow is inferred).
- Whether the TPS23861 addresses come up at 0x20/0x28 after a PoE reset, or need the broadcast program step (`i2cdetect -y` on the gpio bus, or reg 0x11).
- Flash JEDEC ID, the u-boot env and the autoboot interrupt key (serial), plus the full flash backup. Route 1 gives the backup without serial.
- PoE power units for the fan thresholds (`adPoeGetSysPowerCons` 0x4fbd64, not traced).
