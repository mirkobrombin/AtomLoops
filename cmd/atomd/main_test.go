package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirkobrombin/atomloops/internal/otad"
)

func TestIsInstalledMarker(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "installed")
	if isInstalled(marker) {
		t.Fatal("should be false when the marker is absent (fail-safe: live)")
	}
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !isInstalled(marker) {
		t.Fatal("should be true when the marker exists (installed)")
	}
}

func TestCounterFlagsBuildAnArgv(t *testing.T) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	read, advance := counterFlags(fs)
	err := fs.Parse([]string{"--counter-read", "keytool", "--counter-read", "counter-read", "--counter-read", "0x1500018",
		"--counter-advance", "keytool", "--counter-advance", "--to-env"})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := pickCounter("/var/lib/atom/counter", *read, *advance).(otad.CommandCounter)
	if !ok {
		t.Fatal("hardware counter not picked")
	}
	if strings.Join(c.ReadArgv, "|") != "keytool|counter-read|0x1500018" || strings.Join(c.AdvanceArgv, "|") != "keytool|--to-env" {
		t.Fatalf("argv %q %q", c.ReadArgv, c.AdvanceArgv)
	}
	if _, ok := pickCounter("/var/lib/atom/counter", *read, nil).(otad.FileCounter); !ok {
		t.Fatal("half-configured hardware counter used")
	}
}
