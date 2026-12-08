package otad

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mirkobrombin/atomloops/internal/deployment"
)

func mountsFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mounts")
	writeFile(t, p, content)
	return p
}

func TestMountedErofsOnlyCountsErofs(t *testing.T) {
	p := mountsFile(t, "/dev/loop3 /var/.fw-default erofs ro,relatime 0 0\n"+
		"tmpfs /var/.fw-other tmpfs rw 0 0\n"+
		"short line\n")
	got, err := MountedErofs(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got["/var/.fw-default"] || got["/var/.fw-other"] || len(got) != 1 {
		t.Fatalf("mounted = %v", got)
	}
}

func TestFirmwareProbeConfirmPromotesAMountedBundle(t *testing.T) {
	wal := firmwareWAL(t, 1)
	fwdir := t.TempDir()
	firmwareSlotOnDisk(t, fwdir)
	mounts := mountsFile(t, "/dev/loop3 /var/.fw-default erofs ro 0 0\n")
	if _, err := FirmwareProbeConfirm(wal, StageDirs{Firmware: fwdir}, mounts, DefaultFirmwareMountPrefix); err != nil {
		t.Fatal(err)
	}
	d, err := deployment.Load(wal)
	if err != nil {
		t.Fatal(err)
	}
	if d.HasPendingFirmware(testBundle) {
		t.Fatal("a mounted bundle should leave its trial")
	}
	if _, err := os.Stat(filepath.Join(fwdir, testBundle, "firmware-active.img.bak")); !os.IsNotExist(err) {
		t.Fatalf("promotion keeps the backup: %v", err)
	}
	if got := readFileT(t, filepath.Join(fwdir, testBundle, "firmware-active.img")); got != "NEW-IMG" {
		t.Fatalf("active image = %q", got)
	}
}

func TestFirmwareProbeConfirmRollsBackABundleThatDidNotMount(t *testing.T) {
	wal := firmwareWAL(t, 1)
	fwdir := t.TempDir()
	firmwareSlotOnDisk(t, fwdir)
	mounts := mountsFile(t, "tmpfs /var/.fw-default tmpfs rw 0 0\n")
	if _, err := FirmwareProbeConfirm(wal, StageDirs{Firmware: fwdir}, mounts, DefaultFirmwareMountPrefix); err != nil {
		t.Fatal(err)
	}
	if got := readFileT(t, filepath.Join(fwdir, testBundle, "firmware-active.img")); got != "OLD-IMG" {
		t.Fatalf("active image after rollback = %q", got)
	}
}

func TestFirmwareProbeConfirmWithoutBundlesIsANoOp(t *testing.T) {
	msg, err := FirmwareProbeConfirm(filepath.Join(t.TempDir(), "missing.json"), StageDirs{Firmware: filepath.Join(t.TempDir(), "absent")}, "/nonexistent", DefaultFirmwareMountPrefix)
	if err != nil || msg != "no firmware bundles" {
		t.Fatalf("msg=%q err=%v", msg, err)
	}
}
