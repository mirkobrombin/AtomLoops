package otad

import (
	"os"
	"path/filepath"
	"time"
)

const sixOutcomeFile = "error"

func RecordSIXOutcome(bridgeDir, step string, err error) {
	if bridgeDir == "" {
		return
	}
	path := filepath.Join(bridgeDir, sixOutcomeFile)
	if err == nil {
		os.Remove(path)
		return
	}
	text := time.Now().UTC().Format(time.RFC3339) + " " + step + ": " + err.Error() + "\n"
	tmp := path + ".new"
	if os.WriteFile(tmp, []byte(text), 0o644) != nil {
		return
	}
	if os.Rename(tmp, path) != nil {
		os.Remove(tmp)
	}
}
