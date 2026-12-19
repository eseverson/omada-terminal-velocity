/* SPDX-License-Identifier: MIT */
/*
 * Chain-boot stub. Runs in kernel mode, uncached (KSEG1), from a page the helper owns; entered
 * by a jump patched into sys_uselib, with $a0 = the uselib argument = KSEG1 address of the
 * header page. Never returns. Does what U-Boot's bootm would: quiesce, copy the uImage
 * payload to 0x80100000, clean the caches, jump there.
 *
 * Header: [0] N payload pages, [1] number of list pages, [2..] physical addresses of the list
 * pages. Each list page holds up to 1024 physical addresses of 4 KiB payload pages, in order.
 * Position independent: only relative branches, no fixed data addresses. 0x07e00000+ is the
 * stock NIC's descriptor/DMA area (RTL8380_DESC_PHYS_BASE) and must never be written.
 */
	.set	noreorder
	.set	noat
	.text
	.globl	_start
_start:
	move	$20, $4			/* header, KSEG1 */
	/* interrupts off */
	mfc0	$8, $12
	li	$9, ~1
	and	$8, $8, $9
	mtc0	$8, $12
	nop; nop; nop; nop

	/* stop the CPU-port NIC DMA, as rteth_hw_stop() does for RTL838x (CPU port 28) */
	li	$8, 0xbb00e360		/* MAC_L2_PORT_CTRL(28): clear RX/TX */
	lw	$9, 0($8)
	li	$10, ~3
	and	$9, $9, $10
	sw	$9, 0($8)
	li	$8, 0xbb009f58		/* DMA_IF_CTRL: clear tx_rx_enable */
	lw	$9, 0($8)
	li	$10, ~0xc
	and	$9, $9, $10
	sw	$9, 0($8)
	bal	delay
	nop
	li	$8, 0xbb00a174		/* MAC_FORCE_MODE_CTRL(28): link down */
	li	$9, 0x6192c
	sw	$9, 0($8)
	bal	delay
	nop
	li	$8, 0xbb009f50		/* DMA_IF_INTR_MSK */
	sw	$0, 0($8)
	li	$8, 0xbb009f54		/* DMA_IF_INTR_STS: ack all */
	li	$9, -1
	sw	$9, 0($8)
	li	$8, 0xbb009f58		/* DMA_IF_CTRL = 0 */
	sw	$0, 0($8)
	bal	delay
	nop

	/* write back + invalidate the whole D-cache so no dirty line lands on the copy later */
	bal	dcache_wbinv
	nop

	/* copy the pages, uncached on both sides */
	lw	$17, 0($20)		/* payload pages left */
	addiu	$22, $20, 8		/* -> list page addresses */
	li	$18, 0xa0100000		/* destination, KSEG1 view of 0x80100000 */
	lui	$19, 0xa000
nextlist:
	beqz	$17, copied
	nop
	lw	$16, 0($22)
	or	$16, $16, $19		/* list page, KSEG1 */
	addiu	$22, $22, 4
	li	$23, 1024		/* entries left in this list page */
page:
	beqz	$17, copied
	nop
	beqz	$23, nextlist
	nop
	lw	$8, 0($16)
	or	$8, $8, $19		/* source, KSEG1 */
	li	$10, 1024
word:
	lw	$11, 0($8)
	sw	$11, 0($18)
	addiu	$8, $8, 4
	addiu	$10, $10, -1
	bnez	$10, word
	addiu	$18, $18, 4
	addiu	$16, $16, 4
	addiu	$23, $23, -1
	b	page
	addiu	$17, $17, -1
copied:
	bal	dcache_wbinv
	nop
	bal	icache_inv
	nop

	/* no argv/envp: the kernel and rt-loader both treat values below KSEG0 as absent */
	move	$4, $0
	move	$5, $0
	move	$6, $0
	move	$7, $0
	li	$25, 0x80100000
	jr	$25
	nop

delay:
	li	$12, 2000000
1:	addiu	$12, $12, -1
	bnez	$12, 1b
	nop
	jr	$31
	nop

/* Config1: DS[15:13] DL[12:10] DA[9:7]; size = (64 << DS) * (2 << DL) * (DA + 1) */
dcache_wbinv:
	mfc0	$12, $16, 1
	srl	$13, $12, 10
	andi	$13, $13, 7		/* DL */
	beqz	$13, 9f
	nop
	li	$14, 2
	sllv	$14, $14, $13		/* line */
	srl	$15, $12, 13
	andi	$15, $15, 7
	li	$24, 64
	sllv	$24, $24, $15		/* sets */
	srl	$15, $12, 7
	andi	$15, $15, 7
	addiu	$15, $15, 1		/* ways */
	mul	$24, $24, $15
	mul	$24, $24, $14		/* total */
	li	$15, 0x80000000
	addu	$24, $24, $15
1:	cache	0x01, 0($15)		/* Index_Writeback_Inv_D */
	addu	$15, $15, $14
	bne	$15, $24, 1b
	nop
9:	jr	$31
	nop

/* Config1: IS[24:22] IL[21:19] IA[18:16] */
icache_inv:
	mfc0	$12, $16, 1
	srl	$13, $12, 19
	andi	$13, $13, 7		/* IL */
	beqz	$13, 9f
	nop
	li	$14, 2
	sllv	$14, $14, $13
	srl	$15, $12, 22
	andi	$15, $15, 7
	li	$24, 64
	sllv	$24, $24, $15
	srl	$15, $12, 16
	andi	$15, $15, 7
	addiu	$15, $15, 1
	mul	$24, $24, $15
	mul	$24, $24, $14
	li	$15, 0x80000000
	addu	$24, $24, $15
1:	cache	0x00, 0($15)		/* Index_Invalidate_I */
	addu	$15, $15, $14
	bne	$15, $24, 1b
	nop
9:	jr	$31
	nop
