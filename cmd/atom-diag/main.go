// Command atom-diag collects a failure bundle and emits a compact, QR-ready
// report. On a failed boot or install (late-stage, root mounted): it writes the
// full bundle where the user can retrieve it (--out) and prints the compact
// "ATOM-FAIL v1" payload, auto-sized to fit one QR, for a splash to render.
// --qr also writes the payload to a file. --sources adds the distribution's own
// inputs (failed units, session logs) from a JSON file.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mirkobrombin/atomloops/internal/diag"
)

func main() {
	stage := flag.String("stage", "boot", "failure stage: boot | install")
	errLine := flag.String("error", "", "one-line error, if the caller knows it")
	out := flag.String("out", "/run/atom/diag-full.log", "where to write the full bundle")
	qr := flag.String("qr", "", "also write the compact QR payload to this file")
	sources := flag.String("sources", "", "JSON file listing extra sources as {label, path|argv, max}")
	maxBytes := flag.Int("max-bytes", 1800, "QR payload budget in bytes (fits one ECC-M QR; dmesg tail shrinks to fit)")
	flag.Parse()

	cfg := diag.DefaultConfig(*stage, *errLine)
	if *sources != "" {
		extra, err := diag.LoadSources(*sources)
		if err != nil {
			fmt.Fprintf(os.Stderr, "atom-diag: %v\n", err)
		}
		cfg.Sources = append(cfg.Sources, extra...)
	}
	b := diag.Collect(cfg, time.Now)

	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err == nil {
		_ = os.WriteFile(*out, b.Full(), 0o644)
	}
	_, payload, kept := b.CompactWithin(*maxBytes)
	if *qr != "" {
		_ = os.WriteFile(*qr, payload, 0o644)
	}
	fmt.Fprintf(os.Stderr, "id %s, full -> %s (%d bytes), qr payload %d bytes (dmesg lines kept: %d)\n",
		b.ID(), *out, len(b.Full()), len(payload), kept)
	os.Stdout.Write(payload)
	fmt.Println()
}
