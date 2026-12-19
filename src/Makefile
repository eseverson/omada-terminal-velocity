# Cross-compile with the OpenWrt toolchain of a realtek/rtl838x build tree, e.g.
#   make CROSS=~/openwrt/staging_dir/toolchain-mips_24kc_gcc-*_musl/bin/mips-openwrt-linux-musl-
CROSS ?= mips-openwrt-linux-musl-
CC = $(CROSS)gcc
LD = $(CROSS)ld
OBJCOPY = $(CROSS)objcopy
STRIP = $(CROSS)strip

all: chainboot

# Position independent, no absolute jumps: the stub runs from whatever page holds it
stub.o: stub.S
	$(CC) -march=mips32 -mno-abicalls -fno-pic -c $< -o $@

stub.bin: stub.o
	$(LD) -Ttext=0 $< -o stub.elf
	$(OBJCOPY) -O binary -j .text stub.elf $@

stub.h: stub.bin
	xxd -i -n stub_bin $< > $@

chainboot: chainboot.c stub.h
	$(CC) -static -O2 -Wall -Wextra $< -o $@
	$(STRIP) $@

clean:
	rm -f stub.o stub.elf stub.bin stub.h chainboot

.PHONY: all clean
