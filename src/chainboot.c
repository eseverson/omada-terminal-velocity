// SPDX-License-Identifier: MIT
/*
 * chainboot: boot an rt-loader uImage (comp=none, load 0x80100000) from the running stock
 * TL-SG2210MP kernel, without kexec and without touching flash.
 *
 * Every page the stub reads (stub code, header, page lists, payload) is a page of this
 * process, locked and located through /proc/self/pagemap, chosen outside the copy
 * destination and outside 0x07e00000+ (the stock NIC's descriptor/DMA area). Contents are
 * written through the normal mapping and pushed to DRAM with cacheflush(), because the stub
 * runs uncached. The only write to a fixed address is the 16-byte jump into sys_uselib,
 * and only with --go.
 *
 * Usage: chainboot <initramfs-kernel.bin> <sys_uselib-hex> [--go]
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "stub.h"

#define PG		4096u
#define DEST		0x00100000u
#define NIC_AREA	0x07e00000u
#define NR_USELIB	4086
#define NR_CACHEFLUSH	4147
#define BCACHE		3

static void die(const char *m) { fprintf(stderr, "chainboot: %s: %s\n", m, strerror(errno)); exit(1); }
static void fail(const char *m) { fprintf(stderr, "chainboot: %s\n", m); exit(1); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static int pm_fd;
static uint32_t phys_of(void *va)
{
	uint64_t ent;
	if (pread(pm_fd, &ent, 8, (off_t)((uintptr_t)va / PG) * 8) != 8) die("pread pagemap");
	if (!(ent >> 63)) fail("page not present");
	return (uint32_t)((ent & ((1ull << 55) - 1)) * PG);
}

int main(int argc, char **argv)
{
	if (argc < 3)
		fail("usage: chainboot <uImage> <sys_uselib-hex> [--go]");
	int go = argc > 3 && !strcmp(argv[3], "--go");
	uint32_t uselib = strtoul(argv[2], NULL, 16);
	if ((uselib & 0xe0000000u) != 0x80000000u || (uselib & 3))
		fail("bad sys_uselib address");

	int fd = open(argv[1], O_RDONLY);
	if (fd < 0) die("open image");
	struct stat st;
	if (fstat(fd, &st)) die("stat");
	uint8_t *img = malloc(st.st_size);
	if (!img || read(fd, img, st.st_size) != st.st_size) die("read image");
	close(fd);
	if (st.st_size < 64 || be32(img) != 0x27051956u) fail("not a uImage");
	uint32_t size = be32(img + 12), load = be32(img + 16), ep = be32(img + 20);
	if (img[31] != 0 || load != 0x80100000u || ep != load || size + 64 > (uint32_t)st.st_size)
		fail("expected comp=none, load=ep=0x80100000");
	uint32_t n = (size + PG - 1) / PG;
	uint32_t nlist = (n + 1023) / 1024;
	uint32_t need = n + 2 + nlist;		/* payload + stub + header + lists */
	uint32_t dest_end = DEST + n * PG;
	if (dest_end >= NIC_AREA) fail("payload too big");
	if (sizeof(stub_bin) > PG || 2 + nlist > 1024) fail("layout");

	uint32_t npool = need + need / 2 + 512;
	uint8_t *pool = mmap(NULL, (size_t)npool * PG, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pool == MAP_FAILED) die("mmap pool");
	for (uint32_t i = 0; i < npool; i++)
		pool[(size_t)i * PG] = 0;
	if (mlock(pool, (size_t)npool * PG)) die("mlock");
	pm_fd = open("/proc/self/pagemap", O_RDONLY);
	if (pm_fd < 0) die("pagemap");

	uint8_t **va = calloc(need, sizeof(*va));
	uint32_t *pa = calloc(need, 4);
	uint32_t got = 0, skipped = 0;
	for (uint32_t i = 0; i < npool && got < need; i++) {
		uint8_t *v = pool + (size_t)i * PG;
		uint32_t p = phys_of(v);
		if (p < DEST || (p >= DEST && p < dest_end + 0x10000) || p >= NIC_AREA) {
			skipped++;
			continue;
		}
		va[got] = v;
		pa[got++] = p;
	}
	if (got < need) fail("not enough safe pages in the pool");

	/* slots: 0 stub, 1 header, 2..2+nlist-1 lists, then payload */
	uint8_t *stub = va[0], *hdr8 = va[1];
	uint32_t *hdr = (uint32_t *)hdr8;
	memset(stub, 0, PG);
	memcpy(stub, stub_bin, sizeof(stub_bin));	/* big-endian CPU: bytes are the words */
	memset(hdr8, 0, PG);
	hdr[0] = n;
	hdr[1] = nlist;
	for (uint32_t l = 0; l < nlist; l++) {
		uint32_t *list = (uint32_t *)va[2 + l];
		hdr[2 + l] = pa[2 + l];
		memset(list, 0, PG);
		for (uint32_t k = 0; k < 1024 && l * 1024 + k < n; k++)
			list[k] = pa[2 + nlist + l * 1024 + k];
	}
	for (uint32_t i = 0; i < n; i++) {
		uint8_t *dst = va[2 + nlist + i];
		uint32_t off = i * PG, len = size - off < PG ? size - off : PG;
		memset(dst, 0, PG);
		memcpy(dst, img + 64 + off, len);
	}
	for (uint32_t i = 0; i < need; i++)
		if (syscall(NR_CACHEFLUSH, va[i], PG, BCACHE)) die("cacheflush");

	/* verify what is in DRAM, uncached, for every page the stub reads */
	int mem = open("/dev/mem", O_RDWR | O_SYNC);
	if (mem < 0) die("/dev/mem");
	for (uint32_t i = 0; i < need; i++) {
		uint8_t *m = mmap(NULL, PG, PROT_READ, MAP_SHARED, mem, pa[i]);
		if (m == MAP_FAILED) die("mmap /dev/mem page");
		if (memcmp(m, va[i], PG)) fail("DRAM readback differs from the cached copy");
		munmap(m, PG);
	}
	if (phys_of(va[0]) != pa[0] || phys_of(va[need - 1]) != pa[need - 1])
		fail("pages moved");

	printf("payload %u bytes = %u pages, %u list page(s), pool %u (%u skipped)\n",
	       size, n, nlist, npool, skipped);
	printf("stub at phys 0x%08x, header 0x%08x, payload 0x%08x..0x%08x, dest 0x%08x..0x%08x\n",
	       pa[0], pa[1], pa[2 + nlist], pa[need - 1], DEST, dest_end);
	if (!go) {
		printf("dry run ok: nothing outside this process was written\n");
		return 0;
	}
	fflush(stdout);
	sync();

	/* lui k0,hi(stub); ori k0,k0,lo(stub); jr k0; nop   -- stub runs from KSEG1 */
	uint32_t target = 0xa0000000u | pa[0];
	uint32_t jump[4] = { 0x3c1a0000u | (target >> 16), 0x375a0000u | (target & 0xffff),
			     0x03400008u, 0x00000000u };
	uint32_t tpa = uselib & 0x1fffffffu;
	uint8_t *tp = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, mem, tpa & ~(PG - 1));
	if (tp == MAP_FAILED) die("mmap kernel text");
	volatile uint32_t *t = (volatile uint32_t *)(tp + (tpa & (PG - 1)));
	for (int i = 0; i < 4; i++)
		t[i] = jump[i];
	syscall(NR_USELIB, 0xa0000000u | pa[1]);
	fail("returned from uselib: the jump did not take");
}
