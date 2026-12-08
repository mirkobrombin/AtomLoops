package otad

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/mirkobrombin/atomloops/internal/deployment"
)

// ErrCandidateAbandoned reports that the running candidate failed its health
// gate and the next boot returns to the last good release. The caller decides
// whether to reboot now.
var ErrCandidateAbandoned = errors.New("candidate failed its health gate and was abandoned")

func runningCandidate(d *deployment.Deployment) bool {
	bi := bootedIdentity()
	return bi.VerityHash != "" &&
		d.RootFS.PendingHash != "" &&
		bi.VerityHash == d.RootFS.PendingHash &&
		bi.Version != "" &&
		sameRelease(bi.Version, d.RootFS.Pending)
}

func abandonCandidate(d *deployment.Deployment, walPath string, dirs StageDirs, cause error) error {
	cand := d.RootFS.Pending
	d.Rollback()
	if err := writeDeploymentBootState(d, dirs); err != nil {
		return fmt.Errorf("candidate %s failed its health gate (%v), boot-state commit failed: %w", cand, cause, err)
	}
	syscall.Sync()
	if err := d.Save(walPath); err != nil {
		return fmt.Errorf("candidate %s failed its health gate (%v), WAL commit failed: %w", cand, cause, err)
	}
	CleanupNextSlots(dirs)
	syscall.Sync()
	return fmt.Errorf("%w: %s, back to %s: %v", ErrCandidateAbandoned, cand, d.RootFS.Current, cause)
}
