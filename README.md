<p align="center">
  <img src="docs/img/logo.png" alt="Atom Loops" width="128">
</p>

<h1 align="center">Atom Loops</h1>

<p align="center">
  Atomic and reproducible operating-system deployment for embedded and desktop Linux.
</p>

---

Atom Loops is an open source system for atomic and reproducible deployment of the
operating system on embedded and desktop Linux devices. An update is one
transaction: download, verify, switch, with automatic rollback on boot failure.

It is not a Linux distribution and not a package manager. It consumes a finished
system image and owns only the deploy and rollback lifecycle. It needs no
container engine, no registry, and no dedicated partition layout beyond an ESP.

## How it works

A background daemon prepares the update while the system runs: it checks the
revocation list, verifies the signed manifest, downloads only what changed,
re-verifies the artifacts and stages them. Nothing is switched yet.

<p align="center">
  <img src="docs/img/deploy.png" alt="Update flow: revocation check, manifest verification, version and hash comparison, download, pre-verification, staging, transactional update" width="460">
</p>

The switch happens at the next boot, and the boot decides whether it holds. The
initramfs checks the anti-rollback counter, reads the write-ahead log, sets up
dm-verity and swaps the slots; if the attempt counter runs out the device falls
back or enters recovery. Only after enough good boots is the new image promoted.

<p align="center">
  <img src="docs/img/boot.png" alt="Boot layers: firmware verifies the bootloader, the initramfs checks anti-rollback and the WAL then performs the atomic switch, the runtime stabilizes and promotes the fallback" width="560">
</p>

## Status

Under active development, not ready for production.

The first integration target is [Sinty OS](https://github.com/singularityos-lab),
which is where the code is currently exercised end to end. Only x86_64 (UEFI) is
validated so far. The roadmap below states what is implemented and what is not.

The proof of concept this project grew from is kept at the
[`poc`](https://github.com/mirkobrombin/AtomLoops/tree/poc) tag: loopback boot of
a distribution image, plus mocks for the build and deploy infrastructure.

## Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| M1 | Core engine: initramfs, WAL, atomic switch, dm-verity | Largely done |
| M2 | OTA daemon: download, cryptographic verification, deploy | Partial. Manifest verification, revocation and staging work. Zsync delta download is not implemented, artifacts download in full |
| M3 | Secure Boot and kernelcache: UKI and FIT | Partial. UKI only. FIT/U-Boot and `atom-enroll` not started |
| M4 | Hardware anti-rollback: TPM 2.0 and RPMB | Partial. Not validated against TPM or RPMB hardware |
| M5 | Recovery mode | Partial. The recovery agent lives in its own repository. The independent recovery image is not proven |
| M6 | Testing across the target hardware fleet | Not started. x86_64 only |
| M7 | CLI, documentation and public release | Partial. Release runbook only. No integration guide, no reproducible build environment |

## Requirements

- the [Foundation](https://github.com/mirkobrombin/foundation-lang) SDK 1.7.9
- clang 21 and lld, to build the UEFI loader

## Build

```bash
foundationc build atomd -o out/atomd            # any program, by directory
foundationc build atom-build -o out/atom-build
out/atom-build loader x86_64                    # out/bootx64.efi
out/atom-build loader aarch64                   # out/bootaa64.efi
```

`atom-build` also makes the boot images and starts them in a virtual machine;
run it without arguments for the list of commands.

## Components

- `core/` - the library behind every program: the deployment.json WAL (single
  source of truth), staging, trust and signing, live apply, the sealed log.
- `atomd/` - the daemon: boot confirmation, staging, anti-rollback, recovery.
- `updated/` - the update service: checks the feed, downloads, applies live and
  shares releases with neighbours.
- `atom-sign/` - the release tool: root cert, signing key, manifest.
- `boot/` + `atom-init/` - the early-boot engine and its reference init: root
  selection by the signed dm-verity hash, the /var layout, verified firmware
  bundles and the switch to the real init.
- `loader/` - the UEFI loader: boot-slot selection and signature verification
  before chainloading the kernelcache.
- `atom-diag/`, `fw-verify/`, `sealedlogd/` - diagnostics, firmware bundle
  checks and the log collector.
- `atom-build/` - images, the loader build and trials in a virtual machine.

## Security model

Two-level keys: a cold ROOT key signs a short-lived signing certificate and a
revocation list; the operational SIGNING key signs update manifests. The daemon
checks revocation first, then the cert against the root, then the manifest
against the signing key, then the artifacts by SHA256. See
[docs/RELEASE-RUNBOOK.md](docs/RELEASE-RUNBOOK.md).

## Use of Generative AI
Some maintainers might use generative AI tools as assistants while working in Atom Loops, in the spirit of Open Source, I want to be transparent about how, specifically:

- Code comments and documentation
- Boilerplate and repetitive code
- Issue triage (spotting duplicates, outdated reports, grouping similar issues)

Tools vary between contributors (currently mostly Claude and Codex): each AI-assisted commit states the tool and model used in its `Assisted-by` trailer.

### What we don't use it for
Architecture, complex logic, the security and sandboxing model and user experience are designed and written by the maintainers, manually.

### Human review
Every line of generated code, documentation and comments are reviewed by a maintainer before it is merged.

Also, starting from the 10th Sep 2026, the following commit pattern must be used for contributions made with or helped with the AI:

```plain
feat: add support for X

Assisted-by: <tool>:<model-version>
AI-Scope: what the AI generated in this commit, and the prompt used (or a short summary of it)
```

Trivial completions (single lines, renames, formatting) don't need to be marked.

Not following this layout will lead to a closed Pull Request.

## License

GPL-3.0 - see [LICENSE](LICENSE).

Coding agents must also follow [AGENTS.md](AGENTS.md) before changing files,
creating commits, or opening pull requests.
