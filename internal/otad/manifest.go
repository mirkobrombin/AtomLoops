package otad

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Manifest describes an available update: the artifacts to fetch and the hashes
// to verify them against before anything is written to the device. Fields align
// with the PoC daemon (scripts/deploy/ota-daemon-mock.go) plus the doc's
// min_version anti-rollback floor.
//
// rootfs_hash and kernelcache_hash are the SHA256 of the whole downloaded artifact (the
// daemon's pre-install integrity check); the dm-verity root hash that the
// initramfs enforces at boot is separate and lives in the UKI cmdline, so it is
// not duplicated here.
type Manifest struct {
	Version        string   `json:"version"`
	MinVersion     string   `json:"min_version"`
	Arch           string   `json:"arch,omitempty"`
	ProductName    string   `json:"product_name,omitempty"`
	ProductVersion string   `json:"product_version,omitempty"`
	ProductBuild   string   `json:"product_build,omitempty"`
	RootFSURL      string   `json:"rootfs_url"`
	RootFSParts    []string `json:"rootfs_parts,omitempty"`
	RootFSHash     string   `json:"rootfs_hash"`
	// RootFSVerityHash is the candidate's dm-verity ROOT hash (distinct from RootFSHash, the
	// file SHA256). It equals the ATOM_ROOT_HASH baked into the candidate's signed UKI cmdline,
	// and lets the daemon confirm the candidate actually booted. Optional for back-compat.
	RootFSVerityHash string `json:"rootfs_verity_hash,omitempty"`
	// RootFSHashTreeURL points at the dm-verity hash tree for the rootfs image, the
	// sidecar veritysetup needs alongside the data device; RootFSHashTreeHash is its
	// SHA256. The image and its hash tree are only bootable as a pair -- promoting a
	// new image against the previous hash tree fails verity -- so a candidate is only
	// promotable when this is staged too. Same contract the firmware track already
	// follows with FirmwareHashTreeURL.
	RootFSHashTreeURL  string   `json:"rootfs_hashtree_url,omitempty"`
	RootFSHashTreeHash string   `json:"rootfs_hashtree_hash,omitempty"`
	RootFSBlockSize    int      `json:"rootfs_block_size,omitempty"`
	RootFSBlocks       []string `json:"rootfs_blocks,omitempty"`
	Expires            string   `json:"expires,omitempty"`
	KernelcacheURL     string   `json:"kernelcache_url"`
	KernelcacheHash    string   `json:"kernelcache_hash"`
	// KernelcacheSigURL is the loader's Ed25519 signature over the kernelcache;
	// KernelcacheSigHash is its SHA256. The loader refuses to chain a UKI whose
	// signature does not verify, so a new kernelcache promoted next to the previous
	// signature halts the boot. Staged and promoted together with the image.
	KernelcacheSigURL  string `json:"kernelcache_sig_url,omitempty"`
	KernelcacheSigHash string `json:"kernelcache_sig_hash,omitempty"`
	// KernelRelease is the kernel version (uname -r) the kernelcache is built for,
	// e.g. "7.1.3". It lets the daemon couple a kernel change with the matching
	// kernel-bound driver add-on bundles (see CoupledKernelCheck) so a kernel update
	// never strands a GPU driver. Empty means no coupling (firmware-only or legacy).
	KernelRelease string `json:"kernel_release,omitempty"`

	KernelFamilies []KernelFamily `json:"kernel_families,omitempty"`

	LoaderVersion int    `json:"loader_version,omitempty"`
	LoaderURL     string `json:"loader_url,omitempty"`
	LoaderHash    string `json:"loader_hash,omitempty"`
	LoaderSigURL  string `json:"loader_sig_url,omitempty"`
	LoaderSigHash string `json:"loader_sig_hash,omitempty"`

	RecoveryVersion int    `json:"recovery_version,omitempty"`
	RecoveryURL     string `json:"recovery_url,omitempty"`
	RecoveryHash    string `json:"recovery_hash,omitempty"`
	RecoverySigURL  string `json:"recovery_sig_url,omitempty"`
	RecoverySigHash string `json:"recovery_sig_hash,omitempty"`

	// Firmware is an optional, independent OTA track: a signed firmware add-on
	// image with its own version and anti-rollback floor, separate from rootfs
	// and kernelcache so it can be updated on its own cadence. All fields absent
	// means the update carries no firmware change. FirmwareHash is the file
	// SHA256 (pre-install integrity); FirmwareVerityHash is the image's dm-verity
	// root hash, enforced when the boot chain mounts it.
	FirmwareURL        string `json:"firmware_url,omitempty"`
	FirmwareHash       string `json:"firmware_hash,omitempty"`
	FirmwareVerityHash string `json:"firmware_verity_hash,omitempty"`
	FirmwareVersion    int    `json:"firmware_version,omitempty"`
	FirmwareMinVersion int    `json:"firmware_min_version,omitempty"`
	// FirmwareHashTreeURL points at the dm-verity hash tree for the image, the
	// sidecar veritysetup needs alongside the data device. FirmwareHashTreeHash is
	// its SHA256. Required when a firmware track carries a verity root hash.
	FirmwareHashTreeURL  string `json:"firmware_hashtree_url,omitempty"`
	FirmwareHashTreeHash string `json:"firmware_hashtree_hash,omitempty"`

	// FirmwareBundles is the multi-bundle firmware track: independently-versioned,
	// separately-selected add-on bundles (e.g. "intel-wifi-modern", "amdgpu"), each
	// unioned read-only over the base firmware. When present it supersedes the single
	// Firmware* fields above (kept for back-compat and folded in as a "default" bundle
	// by FirmwareBundleList).
	FirmwareBundles []FirmwareBundleSpec `json:"firmware_bundles,omitempty"`

	Apply *ApplySpec `json:"apply,omitempty"`
}

type ApplySpec struct {
	Class    string `json:"class"`
	LiveFrom string `json:"live_from,omitempty"`
}

func ValidApplyClass(class string) bool {
	if class == "" || len(class) > 32 {
		return false
	}
	for _, c := range class {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func (m Manifest) ApplyClass() string {
	if m.Apply == nil {
		return ""
	}
	return m.Apply.Class
}

func OlderRelease(a, b string) bool {
	x, ok1 := versionNum(a)
	y, ok2 := versionNum(b)
	return ok1 && ok2 && x < y
}

func (m Manifest) LiveFrom(running string) bool {
	if m.Apply == nil || m.Apply.LiveFrom == "" || running == "" {
		return false
	}
	return sameRelease(m.Apply.LiveFrom, running)
}

// FirmwareBundleSpec describes one firmware add-on bundle in a manifest. Chips lists
// the drivers/devices it covers (for installer/recovery hardware selection); KernelMin
// and KernelMax bound the kernel range it is declared compatible with.
type FirmwareBundleSpec struct {
	Name         string   `json:"name"`
	URL          string   `json:"url"`
	Hash         string   `json:"hash"`
	VerityHash   string   `json:"verity_hash,omitempty"`
	HashTreeURL  string   `json:"hashtree_url,omitempty"`
	HashTreeHash string   `json:"hashtree_hash,omitempty"`
	Version      int      `json:"version"`
	MinVersion   int      `json:"min_version,omitempty"`
	Chips        []string `json:"chips,omitempty"`
	KernelMin    string   `json:"kernel_min,omitempty"`
	KernelMax    string   `json:"kernel_max,omitempty"`
	OptIn        bool     `json:"opt_in,omitempty"`
	// CriticalDevices lists device-presence checks the early device-probe must pass for
	// this bundle to count as bound (e.g. "net:wlan0", "drm:/dev/dri/card0"). Empty means
	// the bundle is non-critical: a clean overlay mount with no firmware-load failure is
	// enough to confirm it. Critical survival firmware (wifi+display) lives in the base,
	// so most add-on bundles leave this empty.
	CriticalDevices []string `json:"critical_devices,omitempty"`
}

// FirmwareBundleList normalizes the firmware track to a bundle list: the explicit
// FirmwareBundles when present, otherwise the legacy single Firmware* fields folded
// into one bundle named "default", otherwise nil.
func (m Manifest) FirmwareBundleList() []FirmwareBundleSpec {
	if len(m.FirmwareBundles) > 0 {
		return m.FirmwareBundles
	}
	if m.FirmwareURL != "" {
		return []FirmwareBundleSpec{{
			Name: "default", URL: m.FirmwareURL, Hash: m.FirmwareHash,
			VerityHash: m.FirmwareVerityHash, HashTreeURL: m.FirmwareHashTreeURL,
			HashTreeHash: m.FirmwareHashTreeHash, Version: m.FirmwareVersion, MinVersion: m.FirmwareMinVersion,
		}}
	}
	return nil
}

// HasFirmware reports whether the manifest carries a firmware track (any bundle).
func (m Manifest) HasFirmware() bool { return len(m.FirmwareBundleList()) > 0 }

// ParseManifest decodes and validates a manifest. A manifest missing a version
// or any artifact reference is rejected, so staging never runs on a half-formed
// update description.
func Arch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return goarch
}

// ManifestArch is the architecture a manifest's arch field names.
func ManifestArch(a string) string { return manifestArch(a) }

func manifestArch(a string) string {
	if a == "" {
		return "x86_64"
	}
	return a
}

func ParseManifest(b []byte) (Manifest, error) {
	return ParseManifestFor(b, Arch(runtime.GOARCH))
}

// ParseManifestFor validates a manifest built for arch. A manifest without an arch
// field predates per-arch feeds and is x86_64.
func ParseManifestFor(b []byte, arch string) (Manifest, error) {
	if !utf8.Valid(b) {
		return Manifest{}, fmt.Errorf("manifest: invalid UTF-8")
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, err
	}
	switch {
	case m.Version == "":
		return Manifest{}, fmt.Errorf("manifest: missing version")
	case m.RootFSURL == "" || m.RootFSHash == "":
		return Manifest{}, fmt.Errorf("manifest: missing rootfs url/hash")
	case m.KernelcacheURL == "" || m.KernelcacheHash == "":
		return Manifest{}, fmt.Errorf("manifest: missing kernelcache url/hash")
	case manifestArch(m.Arch) != arch:
		return Manifest{}, fmt.Errorf("manifest: built for %s, this computer is %s", manifestArch(m.Arch), arch)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return Manifest{}, err
	}
	for name, value := range map[string]string{
		"product_name": m.ProductName, "product_version": m.ProductVersion, "product_build": m.ProductBuild,
	} {
		for rawName, raw := range fields {
			if strings.EqualFold(rawName, name) && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				return Manifest{}, fmt.Errorf("manifest: invalid %s", name)
			}
		}
		if value == "" {
			continue
		}
		if len(value) > 128 || strings.TrimSpace(value) != value {
			return Manifest{}, fmt.Errorf("manifest: invalid %s", name)
		}
		for _, r := range value {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
				unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
				return Manifest{}, fmt.Errorf("manifest: invalid %s", name)
			}
		}
	}
	// Firmware track (optional): validate every bundle, so staging never runs on a
	// half-formed one. Names must be unique (they are the on-disk slot directories).
	seen := map[string]bool{}
	for _, fw := range m.FirmwareBundleList() {
		switch {
		case fw.Name == "":
			return Manifest{}, fmt.Errorf("manifest: firmware bundle without a name")
		case seen[fw.Name]:
			return Manifest{}, fmt.Errorf("manifest: duplicate firmware bundle %q", fw.Name)
		case fw.URL == "" || fw.Hash == "":
			return Manifest{}, fmt.Errorf("manifest: firmware bundle %q url without hash", fw.Name)
		case fw.VerityHash != "" && (fw.HashTreeURL == "" || fw.HashTreeHash == ""):
			// A verity-enforced bundle needs its hash tree delivered too, or the
			// initramfs could never open dm-verity and the add-on would silently never load.
			return Manifest{}, fmt.Errorf("manifest: firmware bundle %q verity hash without a hash-tree url/hash", fw.Name)
		}
		seen[fw.Name] = true
	}
	return m, nil
}

// VerifySHA256 streams the file at path and checks its SHA256 against wantHex
// (case-insensitive hex). It reads in chunks so a multi-hundred-MB rootfs never
// has to fit in memory. A mismatch or a short/oversized file is an error, so a
// corrupt or truncated download can never be staged.
func VerifySHA256(path, wantHex string) error {
	want, err := hex.DecodeString(wantHex)
	if err != nil || len(want) != sha256.Size {
		return fmt.Errorf("verify: bad expected hash %q", wantHex)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := h.Sum(nil)
	if !hashEqual(got, want) {
		return fmt.Errorf("verify: %s sha256 mismatch: got %x want %s", path, got, wantHex)
	}
	return nil
}

// hashEqual is a length-safe constant-time-ish compare (hashes are public, so
// timing is not sensitive; this just avoids a bytes import).
func hashEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
