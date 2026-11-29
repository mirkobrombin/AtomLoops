package otad

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mirkobrombin/atomloops/internal/deployment"
	"github.com/mirkobrombin/atomloops/internal/sixtpm"
)

var SIXLaunchHandle uint32 = 0x81005358

const (
	sixLaunchPolicyFile = "launch-policy.json"
	sixLaunchJournal    = "launch-journal"
)

type LaunchFixture struct {
	SchemaVersion  int    `json:"schema_version"`
	ReleaseVersion string `json:"release_version"`
	Kernelcache    string `json:"kernelcache_sha256"`
	PCR9Event      string `json:"pcr9_event_sha256"`
	PCR10Event     string `json:"pcr10_event_sha256"`
	PCR11Event     string `json:"pcr11_event_sha256"`
}

type launchObject interface {
	Persist(handle uint32) error
	Release()
	ObjectName() []byte
}

type launchDevice interface {
	Name(handle uint32) ([]byte, bool, error)
	Prepare(policy sixtpm.Policy) (launchObject, error)
	Remove(handle uint32, name []byte) error
	Close() error
}

type tpmDevice struct{ *sixtpm.TPM }

func (d tpmDevice) Prepare(policy sixtpm.Policy) (launchObject, error) {
	return d.TPM.Prepare(policy)
}

var openLaunchDevice = func() (launchDevice, error) {
	t, err := sixtpm.Open()
	if err != nil {
		return nil, err
	}
	return tpmDevice{t}, nil
}

var sixLaunchFault = func(step string) error { return nil }

type launchJournal struct {
	ID          string
	Intent      string
	State       string
	Release     string
	Verity      string
	Kernelcache string
	Name        string
}

func digest32(field, value string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != len(out) || value != strings.ToLower(value) {
		return out, fmt.Errorf("launch policy: %s is not a lowercase SHA-256 digest", field)
	}
	copy(out[:], raw)
	return out, nil
}

func parseLaunchFixture(data []byte, m Manifest) (LaunchFixture, error) {
	var f LaunchFixture
	if err := json.Unmarshal(data, &f); err != nil {
		return f, fmt.Errorf("launch policy: %w", err)
	}
	if f.SchemaVersion != 1 {
		return f, fmt.Errorf("launch policy: schema %d is not supported", f.SchemaVersion)
	}
	if !sameRelease(f.ReleaseVersion, m.Version) {
		return f, fmt.Errorf("launch policy: written for %s, the release is %s", f.ReleaseVersion, m.Version)
	}
	if f.Kernelcache != m.KernelcacheHash {
		return f, errors.New("launch policy: the kernelcache digest is not the one the release signs")
	}
	return f, nil
}

func (f LaunchFixture) policy() (sixtpm.Policy, error) {
	var p sixtpm.Policy
	var zero [32]byte
	kernelcache, err := digest32("kernelcache_sha256", f.Kernelcache)
	if err != nil {
		return p, err
	}
	events := [3][32]byte{}
	for i, field := range []struct{ name, value string }{
		{"pcr9_event_sha256", f.PCR9Event}, {"pcr10_event_sha256", f.PCR10Event}, {"pcr11_event_sha256", f.PCR11Event},
	} {
		if events[i], err = digest32(field.name, field.value); err != nil {
			return p, err
		}
	}
	if p.PCR7, err = sixtpm.ReadPCR(7); err != nil {
		return p, fmt.Errorf("launch policy: read PCR 7: %w", err)
	}
	p.PCR8 = sixtpm.PCR8(kernelcache, nil)
	p.PCR9 = sixtpm.Extend(zero, events[0])
	p.PCR10 = sixtpm.Extend(zero, events[1])
	p.PCR11 = sixtpm.Extend(zero, events[2])
	return p, nil
}

func journalPath(bridgeDir string) string { return filepath.Join(bridgeDir, sixLaunchJournal) }

func readLaunchJournal(bridgeDir string) (launchJournal, bool, error) {
	var j launchJournal
	if _, err := os.Stat(journalPath(bridgeDir)); os.IsNotExist(err) {
		return j, false, nil
	} else if err != nil {
		return j, false, err
	}
	kv := readKeyFile(journalPath(bridgeDir))
	j = launchJournal{ID: kv["id"], Intent: kv["intent"], State: kv["state"], Release: kv["release"],
		Verity: kv["verity"], Kernelcache: kv["kernelcache"], Name: kv["name"]}
	if j.ID == "" || j.Name == "" || j.Release == "" {
		return j, false, errors.New("the SIX launch journal is damaged")
	}
	return j, true, nil
}

func writeLaunchJournal(bridgeDir string, j launchJournal) error {
	body := strings.Join([]string{"id=" + j.ID, "intent=" + j.Intent, "state=" + j.State, "release=" + j.Release,
		"verity=" + j.Verity, "kernelcache=" + j.Kernelcache, "name=" + j.Name}, "\n") + "\n"
	tmp, err := os.CreateTemp(bridgeDir, sixLaunchJournal+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), journalPath(bridgeDir)); err != nil {
		return err
	}
	return syncDir(bridgeDir)
}

func clearLaunchJournal(bridgeDir string) error {
	if err := os.Remove(journalPath(bridgeDir)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncDir(bridgeDir)
}

func loadLaunchFixture(ctx context.Context, work, manifestURL string, m Manifest) (LaunchFixture, bool, error) {
	var data []byte
	if dir, ok := ctx.Value(localDirKey{}).(string); ok {
		b, err := os.ReadFile(filepath.Join(dir, sixLaunchPolicyFile))
		if os.IsNotExist(err) {
			return LaunchFixture{}, false, nil
		}
		if err != nil {
			return LaunchFixture{}, false, err
		}
		data = b
	} else {
		dest := filepath.Join(work, sixLaunchPolicyFile)
		url := manifestURL[:strings.LastIndex(manifestURL, "/")+1] + sixLaunchPolicyFile
		if _, err := FetchTo(ctx, url, dest); err != nil {
			return LaunchFixture{}, false, nil
		}
		b, err := os.ReadFile(dest)
		if err != nil {
			return LaunchFixture{}, false, err
		}
		data = b
	}
	f, err := parseLaunchFixture(data, m)
	return f, err == nil, err
}

func sixTrialArmed(walPath string, dirs StageDirs, j launchJournal) (armed, running bool, err error) {
	d, err := deployment.Load(walPath)
	if err != nil {
		return false, false, err
	}
	running = sameRelease(d.RootFS.Current, j.Release)
	if d.RootFS.Pending != j.Release || d.RootFS.PendingHash != j.Verity {
		return false, running, nil
	}
	boot, err := ReadBootState(filepath.Join(dirs.ESP, "boot-state"))
	if err != nil {
		return false, running, err
	}
	if boot.Target != "next" || !boot.Trial {
		return false, running, nil
	}
	if VerifySHA256(filepath.Join(dirs.ESP, "kernelcache-next.efi"), j.Kernelcache) != nil {
		return false, running, nil
	}
	return true, running, nil
}

func ReconcileSIXLaunch(walPath string, dirs StageDirs, bridgeDir string) error {
	j, ok, err := readLaunchJournal(bridgeDir)
	if err != nil || !ok {
		return err
	}
	armed, running, err := sixTrialArmed(walPath, dirs, j)
	if err != nil {
		return err
	}
	if running {
		if j.State != "committed" || j.Intent != "stage" {
			j.Intent, j.State = "stage", "committed"
			return writeLaunchJournal(bridgeDir, j)
		}
		return nil
	}
	if armed && j.Intent == "cancel" {
		return nil
	}
	name, err := hex.DecodeString(j.Name)
	if err != nil {
		return errors.New("the SIX launch journal is damaged")
	}
	dev, err := openLaunchDevice()
	if err != nil {
		return err
	}
	defer dev.Close()
	current, present, err := dev.Name(SIXLaunchHandle)
	if err != nil {
		return err
	}
	ours := present && bytes.Equal(current, name)
	if armed {
		if ours && j.State != "committed" {
			j.State = "committed"
			return writeLaunchJournal(bridgeDir, j)
		}
		if !ours {
			return clearLaunchJournal(bridgeDir)
		}
		return nil
	}
	if ours {
		if err := dev.Remove(SIXLaunchHandle, name); err != nil {
			return err
		}
	}
	return clearLaunchJournal(bridgeDir)
}

func prepareSIXLaunch(walPath string, dirs StageDirs, bridgeDir string, m Manifest, f LaunchFixture) error {
	if err := ReconcileSIXLaunch(walPath, dirs, bridgeDir); err != nil {
		return fmt.Errorf("stage: reconcile the SIX launch authorization: %w", err)
	}
	if _, pending, err := readLaunchJournal(bridgeDir); err != nil {
		return err
	} else if pending {
		return errors.New("stage: another SIX launch authorization is in use")
	}
	policy, err := f.policy()
	if err != nil {
		return err
	}
	dev, err := openLaunchDevice()
	if err != nil {
		return fmt.Errorf("stage: open the TPM: %w", err)
	}
	defer dev.Close()
	if _, present, err := dev.Name(SIXLaunchHandle); err != nil {
		return fmt.Errorf("stage: read the SIX launch handle: %w", err)
	} else if present {
		return fmt.Errorf("stage: %w", sixtpm.ErrOccupied)
	}
	object, err := dev.Prepare(policy)
	if err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	defer object.Release()
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	j := launchJournal{ID: hex.EncodeToString(id), Intent: "stage", State: "pending", Release: m.Version,
		Verity: m.RootFSVerityHash, Kernelcache: m.KernelcacheHash, Name: hex.EncodeToString(object.ObjectName())}
	if err := writeLaunchJournal(bridgeDir, j); err != nil {
		return fmt.Errorf("stage: record the SIX launch transaction: %w", err)
	}
	if err := sixLaunchFault("journal"); err != nil {
		return err
	}
	if err := object.Persist(SIXLaunchHandle); err != nil {
		return fmt.Errorf("stage: keep the SIX launch authorization: %w", err)
	}
	if err := sixLaunchFault("persist"); err != nil {
		return err
	}
	j.State = "persisted"
	return writeLaunchJournal(bridgeDir, j)
}

func commitSIXLaunch(bridgeDir string) error {
	j, ok, err := readLaunchJournal(bridgeDir)
	if err != nil || !ok {
		return err
	}
	if err := sixLaunchFault("selector"); err != nil {
		return err
	}
	j.State = "committed"
	return writeLaunchJournal(bridgeDir, j)
}

func beginSIXLaunchCancel(bridgeDir string) (launchJournal, bool, error) {
	j, ok, err := readLaunchJournal(bridgeDir)
	if err != nil || !ok {
		return j, false, err
	}
	j.Intent = "cancel"
	return j, true, writeLaunchJournal(bridgeDir, j)
}

func finishSIXLaunchCancel(bridgeDir string, j launchJournal) error {
	if err := sixLaunchFault("disarmed"); err != nil {
		return err
	}
	name, err := hex.DecodeString(j.Name)
	if err != nil {
		return errors.New("the SIX launch journal is damaged")
	}
	dev, err := openLaunchDevice()
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.Remove(SIXLaunchHandle, name); err != nil && !errors.Is(err, sixtpm.ErrForeignObject) {
		return err
	}
	return clearLaunchJournal(bridgeDir)
}
