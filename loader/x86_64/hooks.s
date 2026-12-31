.text
context: movq 1(%rip),%rax
 retq
nothing: xorl %eax,%eax
 retq
halt: pause
 jmp halt
move: movq %rcx,%rax
 movq %rsi,%r9
 movq %rdi,%r10
 movq %rcx,%rdi
 movq %rdx,%rsi
 subq %rdx,%rcx
 cmpq %r8,%rcx
 movq %r8,%rcx
 jb 1f
 rep movsb
 jmp 2f
1: leaq -1(%rdi,%r8),%rdi
 leaq -1(%rsi,%r8),%rsi
 std
 rep movsb
 cld
2: movq %r10,%rdi
 movq %r9,%rsi
 retq
fill: movq %rcx,%r9
 movq %rdi,%r10
 movq %rcx,%rdi
 movl %edx,%eax
 movq %r8,%rcx
 rep stosb
 movq %r10,%rdi
 movq %r9,%rax
 retq
compare: xorl %eax,%eax
1: testq %r8,%r8
 je 2f
 movzbl (%rcx),%eax
 movzbl (%rdx),%r9d
 subl %r9d,%eax
 jne 2f
 incq %rcx
 incq %rdx
 decq %r8
 jmp 1b
2: retq
probe: retq
clock: rdtsc
 shlq $32,%rdx
 orq %rdx,%rax
 retq
