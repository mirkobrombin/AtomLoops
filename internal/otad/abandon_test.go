package otad

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mirkobrombin/atomloops/internal/deployment"
)

func failingHealth(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "50-login"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func stagedCandidate(t *testing.T) (string, StageDirs) {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	base, rootPub := signedFeedV2(t, "verity-v2")
	wal := e2eWAL(t)
	dirs := installedDirs(t)
	if _, err := Stage(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	return wal, dirs
}

func assertBackOnV1(t *testing.T, wal string, dirs StageDirs) {
	t.Helper()
	d, err := deployment.Load(wal)
	if err != nil {
		t.Fatal(err)
	}
	if d.HasPending() || d.RootFS.Current != "v1" || d.RootFS.LastKnownGood != "v1" {
		t.Fatalf("unhealthy candidate kept: %+v", d.RootFS)
	}
	bs, err := ReadBootState(filepath.Join(dirs.ESP, "boot-state"))
	if err != nil || bs != (BootState{Target: "active"}) {
		t.Fatalf("boot-state after abandon: %+v, %v", bs, err)
	}
	for _, path := range []string{
		filepath.Join(dirs.Rootfs, "rootfs-next.erofs"),
		filepath.Join(dirs.ESP, "kernelcache-next.efi"),
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s survived the abandon: %v", path, err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dirs.ESP, "kernelcache-active.efi")); err != nil || string(b) != "v1 kernelcache-active.efi" {
		t.Fatalf("active kernelcache after abandon: %q, %v", b, err)
	}
}

func TestUnhealthyCandidateIsAbandonedOnItsFirstBoot(t *testing.T) {
	wal, dirs := stagedCandidate(t)
	bootedAs(t, "v2", "verity-v2")

	_, err := BootSuccess(wal, failingHealth(t), nil, dirs)
	if !errors.Is(err, ErrCandidateAbandoned) {
		t.Fatalf("BootSuccess = %v, want the candidate abandoned", err)
	}
	assertBackOnV1(t, wal, dirs)
}

func TestCandidateThatTurnsUnhealthyBeforePromotionIsAbandoned(t *testing.T) {
	wal, dirs := stagedCandidate(t)
	bootedAs(t, "v2", "verity-v2")
	if _, err := BootSuccess(wal, t.TempDir(), nil, dirs); err != nil {
		t.Fatalf("first good boot: %v", err)
	}

	_, err := BootSuccess(wal, failingHealth(t), nil, dirs)
	if !errors.Is(err, ErrCandidateAbandoned) {
		t.Fatalf("BootSuccess = %v, want the candidate abandoned", err)
	}
	assertBackOnV1(t, wal, dirs)
}

func TestUnhealthyFallbackBootLeavesTheCandidateAlone(t *testing.T) {
	wal, dirs := stagedCandidate(t)
	bootedAs(t, "v1", "verity-v1")

	_, err := BootSuccess(wal, failingHealth(t), nil, dirs)
	if err == nil || errors.Is(err, ErrCandidateAbandoned) {
		t.Fatalf("BootSuccess = %v, want a plain health failure", err)
	}
	d, err := deployment.Load(wal)
	if err != nil {
		t.Fatal(err)
	}
	if d.RootFS.Pending != "v2" {
		t.Fatalf("candidate dropped by a boot that was not its own: %+v", d.RootFS)
	}
}
