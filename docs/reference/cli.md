# CLI and daemon

Each program has its own directory. `atomd` and `updated` run on the device,
`atom-sign` where releases are signed, `atom-build` where images are made.

```bash
foundationc build atomd -o out/atomd            # any program, by directory
foundationc build atom-build -o out/atom-build
out/atom-build loader x86_64                    # out/bootx64.efi
out/atom-build loader aarch64                   # out/bootaa64.efi
```

## `atomd` (device daemon)

`atomd` runs on the device and owns the deployment side of the lifecycle:

- **Boot confirmation.** On a stable boot it confirms the running candidate and
  promotes it, only ever confirming an image the system actually booted into.
- **Staging.** It checks revocation, verifies the signed manifest and artifacts,
  downloads what changed, and stages the verified image into the inactive slot.
- **Anti-rollback reconciliation.** It reconciles the hardware anti-rollback
  counter with the write-ahead log on a stable boot.
- **Recovery entry.** When there is no good image to boot, it hands off to
  recovery.

It writes the boot-state crash-durably and never switches the running system out
from under itself on its own. A staged release that allows it can be applied
without a reboot with `updated apply-live`; see [Live apply](../concepts/live.md).
On a device without a loader, `updated sync-kernel` installs the booted release's
kernelcache through the system's kernel hooks; see
[Devices without a loader](../concepts/boot.md#devices-without-a-loader).
See [Components](../architecture/components.md) and
[The deployment WAL](../architecture/wal.md).

## `atom-sign` (release tool)

`atom-sign` is the release-side tool that produces the signed artifacts the device
later verifies: the signing certificate and revocation list under the root key,
and the update manifest under the signing key. It is the tool that implements the
producing half of the [trust model](../security/trust-model.md).

The concrete, ordered commands for cutting a release, from generating keys to
signing the manifest, are in the [release runbook](../RELEASE-RUNBOOK.md), which is
kept as the authoritative operational reference so the steps stay in one place.

`atom-sign manifest --apply-class CLASS --live-from VERSION` marks a release as
applicable live from one earlier release. The class is passed to the system's
hooks unchanged.

## `atom-build` (images and trials)

`atom-build` works from the top directory of the repository and leaves what it
makes in `out/`.

| Command | What it makes or does |
| --- | --- |
| `fetch` | downloads the release named by `RELEASE` and `REPO`, then builds the initramfs, the kernelcache and the ESP |
| `verity` | the dm-verity tree and the root hash of the root image |
| `initramfs` | the initramfs around `atom-init`; `ATOM_MODS` names the directory of the kernel modules |
| `kernelcache` | kernel, initramfs and command line in one EFI file; `ATOM_KERNEL` names the kernel |
| `esp`, `system`, `var [SIZE]` | the three partitions |
| `install --image [FILE]` | a whole disk in a file |
| `install DEVICE` | writes the partitions on a disk, after erasing it |
| `loader ARCH [KEY]` | the UEFI loader, for `x86_64` or `aarch64`, with the root key in `KEY` |
| `root-key KEY DIRECTORY` | puts a root key into the sources of a program |
| `qemu terminal`, `gui`, `spice [PORT]` | starts the images in a virtual machine |
| `mock DIRECTORY` | stages an update made of zeros, without a server |
| `disclosure FILE` | checks the commits of a pull request, one JSON object on each line |

## The loader

The UEFI loader in `loader/` selects the boot slot and verifies the image
signature before chainloading the kernelcache. It is built with
`atom-build loader`. It has a silent-by-default trace that can be turned on to follow
a boot on headless hardware.
