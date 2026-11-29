package otad

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSixDownloadProgress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "progress")
	report := sixDownloadProgress(path, 400)
	for _, tt := range []struct {
		done, total int64
		want        string
	}{
		{100, -1, "25\n"},
		{300, 800, "37\n"},
		{800, 800, "99\n"},
	} {
		report(tt.done, tt.total)
		data, err := os.ReadFile(path)
		if err != nil || string(data) != tt.want {
			t.Fatalf("progress %d/%d = %q, %v; want %q", tt.done, tt.total, data, err, tt.want)
		}
	}
}
