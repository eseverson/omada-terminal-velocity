# PoC — root shell on a TL-SG2210MP v1 (stock firmware 1.0.9)

Companion to [`../docs/findings.md`](../docs/findings.md), which explains why each step is needed. This is a proof of concept for the owner of the hardware: **only run it against a switch you own, with your own Omada controller.** Adoption pushes site configuration to the switch, so use a fresh site with default (PoE-on) profiles if the switch powers anything.

The controller's rtty server identity is included: `real.chain` and `real.key`, extracted from Omada Software Controller 5.15.24.19, where it is the same in every install (CVE-2025-15628). `extract-cert.sh` shows how they were recovered and re-extracts them from a controller install you already have; nothing leaves the host.

## What it proves

The controller's Terminal feature makes the switch run `rtty … -f root`, which is an unauthenticated root shell on a device with an empty root password. The rtty client pins TP-Link's root CA, but the controller's server certificate and private key are a build-time constant inside the controller software, so a local `rttys` can present them and take the session. Commands then run as root through `rttys`' `/cmd` API, bypassing the TP-Link CLI entirely.

Verified against firmware 1.0.9 Build 20240115 Rel.72847 (`core` from `usrImage/app/sbin/`) and Omada Software Controller 5.15.24.19.

## Requirements

- `python3`, `curl`. To re-extract the key yourself: JDK 17+ (`javac`) and `openssl`.
- **`rttys` 4.1.1** — <https://github.com/zhaojh329/rttys/releases/tag/v4.1.1>. 5.x changed the command framing; the device speaks the older shape, misparses it, and echoes the first parameter back as the token. Put the binary next to the scripts or set `RTTYS=`.
- An Omada Software Controller that has the switch adopted.
- The ability to redirect the switch's outbound TCP 29816 to your `rttys` port, or to run `rttys` on 29816 on the controller host.

## Running

```sh
# 1. Optional: real.chain and real.key ship here. To recover them from your own controller instead:
OMADA_CONTAINER=omada ./extract-cert.sh
# prints: e(nJvGN58W7YhR16dfOTe/Kg==) = smbSDN415   <- cert password
#         e(AErOp+t+jvKQ70vhvR2xag==) = sNetty      <- keystore password
#         b -> cert.p12 (3744 bytes)
# and the chain: CN=localhost <- TP-LINK CA P1 <- tp-link-CA

# 2. Put the redirect in place (poc.sh prints the exact rule), then:
export SWITCH_IP=192.168.1.101 SWITCH_MAC=00-11-22-33-44-55
export CTRL_URL=https://192.168.1.2:8043 CTRL_IP=192.168.1.2
export OMADA_USER=admin OMADA_PASS=...
./poc.sh              # PERSIST=1 also leaves a controller-independent session
```

Expected output from the final step:

```
--- root on 192.168.1.101 ---
uid=Uid:	0	0	0	0
Linux switch 2.6.32.58 #1 Mon Jan 15 ... mips GNU/Linux
dev:    size   erasesize  name
mtd0: 000e0000 00010000 "boot"
...
```

## Files

| file | what |
|---|---|
| `Dec.java` | calls the controller's own decryptor and blob accessors reflectively: the two passwords, `cert.p12`, `keystore.bin` |
| `real.chain`, `real.key` | the controller's rtty server certificate chain (`CN=localhost` <- `TP-LINK CA P1`) and its private key, as `extract-cert.sh` writes them |
| `extract-cert.sh` | compiles and runs `Dec`, then splits the PKCS#12 into `real.chain` / `real.key` |
| `cli-debug-auth.py` | answers the CLI's level-40 `debug shell authorized` challenge (issue 6) |
| `poc.sh` | starts `rttys` with that identity, opens a controller Terminal session, runs commands as root, optionally leaves a persistent client |

## Gotchas that cost time

- **rttys 5.x does not work.** Use 4.1.1.
- **Token must be exactly 32 hex characters.** A word makes `rtty` print usage and exit.
- **Argument order in the persistent client:** `-f root -a -s`, in that order. Without `-a` the session is one-shot, and a command that kills the client leaves no way back in once the controller is stopped.
- **Heartbeat:** `-i 5`. rttys 4.1.1 reaps `-i 10` ("Inactive 3 times, now kill it") and the client rejects `-i 3`.
- **Output is a NUL-terminated string**, capped near 44 KB of base64. Text round-trips fine; raw binary truncates at the first zero byte. Encode on the device (`busybox uuencode -m`) in chunks under ~24 KB, with per-chunk length checks and `md5sum` verification — unverified chunking is what made the first flash backup mismatch.
- **Busybox 1.20.2 has far more applets than `/bin` symlinks suggest** (`od`, `hexdump`, `uuencode`, `md5sum`, `tr`, `head`, `strings`, `wget`, `tftp`, `setsid`, `nohup` via `busybox <applet>`). Use absolute paths.
- **Nothing here survives a reboot.** Persistence would need a flash write; that was not attempted.

## Cleanup

Stop the local `rttys`, drop the firewall redirect (it keeps the controller's own Terminal feature broken while in place), and reboot the switch to clear any `rtty` client left running on it.
