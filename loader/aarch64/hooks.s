.text
context: ldr x0, .+8
 ret
nothing: mov x0, #0
 ret
halt: wfe
 b halt
move: mov x3, x0
 sub x4, x0, x1
 cmp x4, x2
 b.lo 5f
1: subs x2, x2, #16
 b.lo 2f
 ldp x4, x5, [x1], #16
 stp x4, x5, [x3], #16
 b 1b
2: add x2, x2, #16
3: cbz x2, 4f
 ldrb w4, [x1], #1
 strb w4, [x3], #1
 sub x2, x2, #1
 b 3b
4: ret
5: add x1, x1, x2
 add x3, x3, x2
6: cbz x2, 4b
 ldrb w4, [x1, #-1]!
 strb w4, [x3, #-1]!
 sub x2, x2, #1
 b 6b
fill: mov x3, x0
 and x1, x1, #255
 mov x4, #0x0101010101010101
 mul x1, x1, x4
1: subs x2, x2, #16
 b.lo 2f
 stp x1, x1, [x3], #16
 b 1b
2: add x2, x2, #16
3: cbz x2, 4f
 strb w1, [x3], #1
 sub x2, x2, #1
 b 3b
4: ret
compare: mov x3, #0
1: cbz x2, 2f
 ldrb w3, [x0], #1
 ldrb w4, [x1], #1
 sub x2, x2, #1
 subs w3, w3, w4
 b.eq 1b
2: mov w0, w3
 ret
probe: ret
clock: mrs x0, cntvct_el0
 ret
