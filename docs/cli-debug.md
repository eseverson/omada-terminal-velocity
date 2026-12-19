# TL-SG2210MP v1: hidden CLI debug commands (`bcm-cli`, `dbg`, and friends)

Firmware 1.0.9 Build 20240115 Rel.72847, static analysis, plus the live test at the end. Done while porting OpenWrt to the switch. Addresses are virtual addresses in `usrImage/app/sbin/cli_server` (MIPS32 BE, load base 0x400000, file offset = vaddr - 0x400000 for .rodata/.text) unless marked `core`. Both binaries export almost every function name in `.dynsym`, so names below are the vendor's own. Tools: capstone, pyelftools, radare2 with r2ghidra.

## TL;DR

- `bcm-cli` and `dbg` are children of `debug` and need CLI access level 40. Both handlers are empty stubs in this build: `debug bcm-cli` does nothing, `debug dbg <module>` parses its argument and does nothing.
- Access levels (session field +0x20): login = 10 (`>`), `enable` = 20 (`#`), `enable` with the hardcoded debug password = 30 (`%`), `debug shell authorized` RSA challenge = 40. A command is visible and runnable only if session level >= node level.
- The real shell commands are top-level `bash` (`system("sh")`), `rtk` (`system("diag")`) and `bcm` (IMI call `cli_bcmShell`). They sit at level 55 (0x37). No code in `cli_server` ever sets a session level above 40, so they are unreachable in this build. `cli_bcmShell` has no handler in `core`. `diag` exists (`/bin/diag` in the kernel's initramfs), but `rtk` stays unreachable.
- Everything reachable at level 30 or 40 that touches hardware goes to `core` functions that are 8-byte `return 0` stubs (`debug mac-reg`, `debug phy`, `debug fan`, `debug mac cmd`). `debug serdes` is real and changes SerDes TX parameters, so it can break links.
- Conclusion for the OpenWrt port: there is no CLI route to a Linux shell, raw register access or flash write. The debug levels are safe to look at but give nothing useful for the port. (The shell came from the Omada controller's Terminal instead, see [findings.md](findings.md).)

## 1. Command tree, node struct and the access-level mechanism

The CLI engine (RCC, from WindManager) is linked into `cli_server`. The whole tree is static data rooted at `mRootCmdNode` = 0x5b7720 (`cli_Cli_Start` → `cliStart("publicWMB", …, mRootCmdNode, …)`). Each node is 0x30 bytes:

| off | meaning |
|---|---|
| +0x00 | keyword |
| +0x04 | help text (NULL = no help shown) |
| +0x0c | flags (bit0 = has a `no` form, 0x8000/0x200/0x100/0x4 are other parser flags) |
| +0x14 | **required access level** |
| +0x18/+0x1c | child count (<<16) / child array |
| +0x20/+0x24 | parameter count (<<16) / parameter array (0x14-byte entries: name, type, id, flags, typeinfo) |
| +0x28/+0x2c | action count (<<16) / action array (0x10-byte entries: 0 = normal or 1 = `no` form, handler, …) |

Hiding is just the level field. `MISC_NodeProhibited` (0x53f8a0) calls `wmAccessReadOkay(session+0x20, node+0x14)` (0x518740), which allows the node if `(sess & 0xffff) >= (node & 0xffff)`. A node above your level is left out of `?` and rejected as "Bad command". At startup `Modify_AccessLevel` (0x527c38) also sets level 100 (0x64) on nodes in categories 1–6/11–16 whose feature isn't in `cli_regist`, which is why `debug ?` only showed `mac` and `show` for admin and hid ip/spanning-tree/tppacket.

Session levels and where they are set:

| level | prompt | set by |
|---|---|---|
| 10 (0xa) | `>` | login: console 0x5287a8 / 0x5287fc, SSH 0x528290 |
| 20 (0x14) | `#` | `enable` → `RCC_UTIL_Enable` 0x52d5dc via `fwcli_authCallBack` 0x5467b0 |
| 30 (0x1e) | `%` | `enable` + debug password (same functions, 0x54694c) |
| 40 (0x28) | unchanged | `debug shell authorized` → `cli_shellAuth` 0x545b30, stores 0x28 at 0x545df4/0x545df8 |
| 55 (0x37) | – | **never set.** No `li 0x37` exists in `cli_server` text, and every store to session +0x20/+0x24 was checked: cli_create (20, console env), login (10), Enable (20/30), Disable/Disable_tp (10), shellAuth (40). |

Node levels in the `debug` subtree (`debug` itself = 0x5b7870, level 0xb, 33 children at 0x5b7fd4):

- level 11–12 (admin can see them if the feature is registered): `debug mac cmd`, `debug show {dump-info, ecs, fan, mac temperature, power, rtl8231, top, tpcl counter}`, `debug arp/ip/netif/syslog/static-route/tppacket …` message toggles, `debug ip route {debug,dump,test}`
- level 30: `debug shell`, `debug shell authorized`, `debug mac debugInfo …`, `debug show mac {filter,portsec,static,statistic}`, `debug show tpcl`, `debug ip igmp {all,…}`
- level 31: top-level `who`, `whoami`
- level 40: `debug all`, `arp-show`, **`bcm-cli` (0x5b8064)**, **`dbg` (0x5b8094)**, `end-pool-show`, `end-pool-used`, `end-reset`, `end-status-dump`, `fan`, `if-show`, `inet-show`, `mac-reg`, `mac-vlan`, `mem-show`, `mib-show`, `phy`, `serdes`, `task-show`, `lldp`, `loopbackDetection`, `vlan`, `voice`, plus `configure spanning-tree tc-defend`, `configure voice vlan aging`
- level 55, no help text: top-level **`bash` (0x5b7750), `bcm` (0x5b7780), `rtk` (0x5b7ae0)**, and a few config nodes (`monitor session source vlan`, `routeInterface jumbo`, `auto-voip auth`, `switchport voice`, `show mvr interface … members`)

## 2. Gates

### Level 30: hardcoded enable password

`fwcli_authCallBack` (0x5467b0), called by `enable`:

1. Defaults to level 20, then IMI `imi_swCliGetEnablePwd` (`core` 0xd5ff8c, which returns the first byte of the configured enable password). **If no enable password is configured, it returns 0 and you get level 20 with no prompt**, so the debug password can't be entered at all.
2. Otherwise it prints `Password:`, reads the line, **reverses the string in place** (loop 0x5468d8–0x546920, full reversal checked by hand), then `strcmp(reversed, "DebugPassword26508183")` (string at 0x5948e0). On a match it sets level 0x1e (30) and the prompt suffix `%`. If not, it falls through to the normal `imi_swEnablePwdAuthentication` (level 20 on success).

Read literally, the input that matches would be `38180562drowssaPgubeD` (the constant reversed). The live test below shows otherwise: the line editor hands the input over reversed, so the code's own reversal restores it, and **`DebugPassword26508183` typed as-is is the one that works**. A wrong password only prints `Error password!`, and no lockout counter is involved.

### Level 40: `debug shell authorized` RSA challenge

`cli_shellAuth` (0x545b30):

- If global 0x6075ec == 0x3a5b7c9d, it prints "Already get authorization." and **does not raise the current session**. The magic is written on the first success and lasts until reboot, so only the first authorized session per boot gets level 40.
- `srand(time(NULL))`, then 6 characters `(unsigned)(rand()/2147483647.0*25+97)`, so `a`–`y` (doubles at 0x5964b0: 2147483647.0, 25.0, 97.0). The buffer is 10 bytes zeroed and the loop runs 6 times (0x545c54–0x545ce0).
- `t_encrypt` (0x5459b8) loads `/tplink/exe/data/verify_pub.key` (`usrImage/data/verify_pub.key` in the image) and does `RSA_public_encrypt(RSA_size, buf, out, key, RSA_NO_PADDING)`. Output is printed as `Authorized code: <32 hex chars>`.
- Prompts `Enter your password :`, input must be ≤40 chars, `strncmp(input, code, 10)`. In practice: type the 6 letters.
- On success: session +0x20/+0x24 = 0x28, the enabled flag is set, and it prints `Password OK...`.

How the unlock value is derived: it is the RSA-decrypted challenge. **The public key is only 128 bits** (`openssl rsa -pubin -text`: "Public-Key: (128 bit)", e = 65537, no padding), so the modulus factors in seconds with standard tools and the challenge can be decrypted offline. Separately, the plaintext depends only on the switch clock (`srand(time(NULL))`, first 6 `rand()` outputs), so knowing the switch time to within a few minutes also gives it. Both were later confirmed: the modulus was factored and the challenge answered on the switch (end of this page).

### Level 55

None found. No password, flag, env/config value or OEM switch raises a session to 55. The level-55 nodes are compiled in but disabled by their level. Only `cli_server` was checked for level stores. The shared libraries (`libservice*`, `libpal`, `libvx2linux`) were not exhaustively checked, but the session struct is private to the RCC code in `cli_server`.

## 3. What `cli_bcmShell` / `bcm-cli` do

- `debug bcm-cli` → action `wmcli_bcmCli` (0x440014) = `jr ra; move v0, zero`. **No-op.**
- The string `cli_bcmShell` belongs to the hidden top-level `bcm` command: `wmcli_bcm` (0x4b9164) → `imi_execute(sess, 0, 2, "cli_bcmShell", buf)`, an IMI request to `core`. **`core` has no `cli_bcmShell` handler or string** (grep over the whole unpacked image finds it only in `cli_server`). It is Broadcom-platform leftover code and would just fail even if reachable (level 55).
- Hidden top-level `rtk` → `wmcli_rtk` (0x4fe594): `system("stty cooked echo"); system("diag"); system("stty cbreak -echo …")`. That would run the Realtek SDK `diag` shell as a separate process, and `/bin/diag` is in the kernel's initramfs (not in the app squashfs). Level 55, unreachable.
- Hidden top-level `bash` → `wmcli_bash` (0x4fe5f4): same stty wrapping around `system("sh")`. A real Linux shell, but level 55 makes it unreachable. Note (inferred): `system()` runs on `cli_server`'s own stdio, so even if it were reachable it would probably land on the serial console, not on an SSH/telnet session.

No BCM-style or diag shell dispatch table is reachable, so there is no list of flash/mem/GPIO/I2C shell commands to give.

## 4. What `dbg` ("Debug system") does

`debug dbg <module>`: one string parameter `module` ("Module name", param 0x5bc3bc). Handler `wmcli_debug_dbg` (0x440d58) only calls `RCC_DB_RetrieveParam(…, "module", 0x101, …)` and returns. **No-op.**

The other level-40 debug commands, traced into `core`:

| command | syntax (from param tables) | backend | effect |
|---|---|---|---|
| `debug mac-reg` | `dev addr [data]` | `imi_cli_port_reg` → `adMiscRegisterRead/Write` (`core` 0x4f3318/0x4f3320, 8 bytes) | stub, prints 0 |
| `debug phy` | `port page addr [data]` | `imi_cli_port_phy` → `adPHYRegRead/Write` (`core` 0x4e9a48/0x4e9a50, 8 bytes) | stub |
| `debug fan` | `lvl` (0–16) | `imi_cli_debug_fan` → `adFanDebugSpeedSet` (`core` 0x4f3300, 8 bytes) | stub |
| `debug serdes` | 8 params incl. `txAmp`, `txAmpAdjEn`, `txAmpShft`, `txEmphEn` | `imi_cli_set_port_serdes` (`core` 0xab9304, 608 bytes) | **real: changes SerDes TX amplitude/emphasis, can drop links** |
| `debug arp-show`, `if-show`, `inet-show`, `mem-show` | – | 8-byte stubs in `cli_server` | no-op |
| `debug task-show`, `mib-show`, `end-*` | small args | small handlers | read-only info (not traced further) |

## 5. Other routes checked

- `debug mac cmd <cmd_id> [p1 p2 p3]` (level 11, admin can reach it): `wmcli_debugMacCmd` → `imi_cli_macDebugCmd` (`core` 0x82c158) → `swFdbDebugCmd` (`core` 0x819854) prints the arguments and `Not Implement`. There is no ID table.
- `debug ip route test` (level 11) → `imi_cli_runUnitTest` (`core` 0xd33ecc): prints route-manager internals for 192.168.0.100 / VLAN 3. Harmless.
- `enable-admin` (`fwcliEnableAdminCallBack`) is the AAA role-escalation path, with the same string reversal. It gives no level above 20.
- `system` is imported by `core` (`core` dynsym). In `cli_server` the only callers on the debug paths are `wmcli_bash`/`wmcli_rtk`. No CLI path to TDDP was found: no `tddp` string in `cli_server`, and UDP 1040 is closed as already noted.
- Legitimate flash writers reachable as admin: `firmware upgrade` (TFTP, level 11), `copy tftp …`, `configure boot application`. They take TP-Link images only and are the vendor's normal upgrade path, not a primitive for writing an OpenWrt image.
- Side note: `usrImage/data/ca.key` is a PEM RSA private key shipped in the image, identical on every unit. Verified 2026-12-14: it is the HTTPS key (its public key matches `ca.crt`, `C=HK, CN=SMB`, 2019-01-01 to 2038-12-27, and the cert the live switch serves on 443). It is NOT the SSH host key; that one is generated on the device.

## Key sequences for the owner (standalone switch, SSH, normal admin login)

All of this is optional: it confirms the analysis but unlocks nothing useful for the port.

1. Log in → `SG2210MP>` (level 10). `enable` → `#` (level 20). `debug ?` should list only `mac`, `show` (and maybe a few registered modules).
2. To try the level-30 password, an enable password has to exist first: `configure` → `enable password 0 <something>` → `end`. Then `disable` (or log out and back in) → `enable` → at `Password:` type `DebugPassword26508183`. Expected: the prompt ends in `%`, and `debug ?` / `debug shell ?` now show `shell` → `authorized`. Then remove the enable password again (`configure` → `no enable password`).
3. At level 30: `debug shell authorized` prints `Authorized code: <32 hex>` and asks for a password. Answer with [`../poc/cli-debug-auth.py`](../poc/cli-debug-auth.py) (below), or stop here (Ctrl-C/Enter gives "Invalid password."). Writing down one `Authorized code` together with `show system-time` would document the challenge. It changes nothing.
4. Expected results that confirm the analysis: `bash`, `bcm`, `rtk`, `debug bcm-cli`, `debug dbg` stay "Bad command" at levels 20 and 30.

Risks: none of steps 1–4 writes flash or reboots. Avoid `debug serdes` (link drop on the PoE/AP ports) and `debug all` (log flood) if level 40 is ever reached. `reset`, `reboot`, `firmware upgrade`, `copy … startup-config`, `remove` and `boot application` are the normal commands that change state.

### Level 40 challenge: factored (2026-12-14)

The 128-bit `verify_pub.key` modulus `0xcb0568da548cb0cb4532d6438e10d5a7` = **15976766420956698167 × 16890862905973195793** (sympy `factorint`, 0.6 s). With e = 65537 the private exponent follows directly. This responder, saved as [`../poc/cli-debug-auth.py`](../poc/cli-debug-auth.py), decrypts an `Authorized code:` and prints the 6-letter answer. The live test below used it.

```python
#!/usr/bin/env python3
"""Answer the TL-SG2210MP v1 (fw 1.0.9) `debug shell authorized` challenge.

The switch prints `Authorized code: <32 hex>` = RSA_public_encrypt(buf, RSA_NO_PADDING)
with the 128-bit key in /tplink/exe/data/verify_pub.key; buf holds 6 lowercase letters.
The modulus factors instantly, so decrypt with the derived private exponent.
Usage: cli-debug-auth.py <authorized-code-hex>
"""
import sys

N = 0xCB0568DA548CB0CB4532D6438E10D5A7
P, Q = 15976766420956698167, 16890862905973195793
E = 65537
assert P * Q == N
D = pow(E, -1, (P - 1) * (Q - 1))


def answer(code_hex: str) -> tuple[bytes, str]:
    c = int(code_hex.strip(), 16)
    m = pow(c, D, N)
    raw = m.to_bytes(16, "big")
    letters = "".join(chr(b) for b in raw if 0x61 <= b <= 0x7A)
    return raw, letters


if __name__ == "__main__":
    raw, letters = answer(sys.argv[1])
    print("plaintext bytes:", raw.hex())
    print("answer:", letters)
```

### Live test on the switch (2026-12-14, fw 1.0.9, standalone)

- A temporary `enable password 0 <tmp>` was set so `enable` prompts. `38180562drowssaPgubeD` (reversed) gave `Error password!`; **`DebugPassword26508183` typed as-is gave level 30** (prompt `TL-SG2210MP%`). So the input arrives reversed before the code's own reversal; the "as typed" spelling is the one to use.
- `debug shell authorized` printed `Authorized code: 11daa11f644dcffb608be17ec4b8fa83`. The responder decrypted it to `796e77746c72` + 10 zero bytes, which is **`ynwtlr`** (letters at the start of the block). The switch answered `Password OK...`, giving **level 40 confirmed**.
- At level 40, `debug ?` lists: all, arp, arp-show, bcm-cli, dbg, end-pool-show, end-pool-used, end-reset, end-status-dump, fan, if-show, inet-show, ip, ipv6, lldp, loopbackDetection, mac, mac-reg, mac-vlan, mem-show, mib-show, netif, phy, serdes, shell, show, spanning-tree, static-route, syslog, task-show, tppacket, vlan, voice. `debug bcm-cli` takes `<cr>` (not run). `bash` is still `Bad command` (level 55, as predicted).
- Cleanup: `no enable password`; `show running-config | include enable` shows no enable password left. Nothing was written to flash beyond the running config, and nothing rebooted. Level 40 is now spent for this boot (first authorized session only).
