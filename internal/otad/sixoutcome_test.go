package otad

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSIXOutcomeIsKeptUntilTheNextSuccess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "error")
	RecordSIXOutcome(dir, "stage-six", errors.New("stage: open the TPM: denied"))
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "stage-six: stage: open the TPM: denied") {
		t.Fatalf("recorded %q", got)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	RecordSIXOutcome(dir, "stage-six", nil)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the error outlived a success")
	}
	RecordSIXOutcome("", "stage-six", errors.New("x"))
}
