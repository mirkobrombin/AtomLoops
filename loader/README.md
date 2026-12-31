# Atom Loops EFI loader

The program the firmware starts. It paints the boot screen, picks a slot from
`boot-state` on the ESP, checks the signature and the version of its kernel,
measures it into the TPM and starts it. When a slot cannot start, the next good
one does, and recovery is the last.

While it waits two seconds for a key it already reads and checks the kernel, so
a normal start does not pay for the signature check. Any key opens the chooser;
Ctrl+Shift+D shows what the loader did so far.

## Build

    atom-build loader x86_64 root.pub     # out/bootx64.efi
    atom-build loader aarch64 root.pub    # out/bootaa64.efi

Without a key the loader trusts the development one in `src/rootkey.fn`. Next to
it comes `out/stage2-ARCH.efi`, which stands for a kernel in trials.

## Layout

`src/` is the loader itself, an ordinary library: its tests run on Linux with
`foundationc test loader`. `x86_64/` and `aarch64/` hold the entry point and the
few steps the language cannot express, as machine code:

| Name | x86_64 | aarch64 | Does |
| --- | --- | --- | --- |
| `atom_context_hook` | 2 instructions | 2 instructions | returns the address of the runtime state |
| `atom_nothing_hook` | 2 instructions | 2 instructions | returns zero, for hooks the loader does not use |
| `atom_halt_hook` | 2 instructions | 2 instructions | stops after a failed check |
| `atom_move` | 19 instructions | 23 instructions | copies memory, overlapping or not |
| `atom_fill` | 9 instructions | 14 instructions | fills memory with a byte |
| `atom_compare` | 12 instructions | 9 instructions | compares memory |
| `atom_probe` | 1 instruction | 1 instruction | accepts a large stack frame |
| `atom_clock_code` | 4 instructions | 2 instructions | reads the cycle counter |

The assembler sources of these bytes are in `x86_64/hooks.s` and
`aarch64/hooks.s`.

## Kernel families

On aarch64 the loader reads the root `compatible` of the device tree the
firmware hands over. A board whose family has its own kernels boots
`kernelcache-<slot>.<family>.efi` (signed like every slot) when that file is
on the ESP, and the mainline `kernelcache-<slot>.efi` otherwise.

| compatible | family |
| --- | --- |
| `nvidia,tegra234` | `l4t` |
