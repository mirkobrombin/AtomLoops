# Components

Atom Loops is a small set of components with sharp boundaries: a daemon that
prepares updates, a signing chain and release tooling, an early-boot engine, and a
UEFI loader. All of it is written in Foundation, one directory for each program
or library.

## Map

| Component | Path | Role |
| --- | --- | --- |
| Deployment WAL | `core/` | The `deployment.json` write-ahead log, the single source of truth for slot state. |
| OTA daemon | `core/` + `atomd/` | Boot confirmation, staging, anti-rollback reconciliation, recovery entry. |
| Trust and signing | `core/` + `atom-sign/` | The two-level key chain (root, signing certificate, manifest) and the release tooling. |
| Initramfs engine | `boot/`, `atom-init/` | Root selection by the signed dm-verity hash, the `/var` layout, verified firmware and the switch to the real init. |
| UEFI loader | `loader/` | Boot-slot selection and signature verification before chainloading the kernelcache. |

## The daemon (`atomd`)

`atomd` is the long-running side. It confirms a candidate boot, stages verified
updates into the inactive slot, reconciles the hardware anti-rollback counter with
the write-ahead log, and hands off to recovery when there is nothing good to boot.
It only ever writes the boot-state crash-durably; it never switches the running
system out from under itself.

## The signing tooling (`atom-sign`)

`atom-sign` is the release-side tool. It produces the signed artifacts the daemon
later verifies: the signing certificate and revocation list under the root key,
and the update manifest under the signing key. See [Trust model](../security/trust-model.md)
for the chain it builds.

## The initramfs engine

The `boot` package is the early-boot engine and `atom-init` is the
reference init built on it. It runs before the real init: it finds the root slot
whose dm-verity tree matches the root hash of the signed kernel command line,
sets up loop devices and dm-verity through the kernel interfaces directly, lays
out the persistent `/var`, unions the verified firmware bundles and switches to
the real init. A locked device never falls back to a raw, unverified root. It is
the last gate before the real system takes over.

A distribution may ship `atom-init` as is or write its own init, but that init
uses the `boot` package: the root selection and the `/var` isolation it enforces
are the Atom Loops boot contract, and its tests pin that contract.

## The loader

`loader/` is the UEFI loader. It selects the boot slot and verifies the
image's signature before chainloading, so an unverified kernelcache never runs.
It runs without an operating system, so `atom-build loader` builds and links it.

## Building

```bash
foundationc build atomd -o out/atomd            # any program, by directory
foundationc build atom-build -o out/atom-build
out/atom-build loader x86_64                    # out/bootx64.efi
out/atom-build loader aarch64                   # out/bootaa64.efi
```

Requirements: the **Foundation SDK 1.7.9**, with **clang** and **lld** for the
loader.
