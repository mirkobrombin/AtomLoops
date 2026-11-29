package otad

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirkobrombin/atomloops/internal/deployment"
	"github.com/mirkobrombin/atomloops/internal/sixtpm"
)

type fakeTPM struct {
	handles map[uint32][]byte
	made    int
	refuse  error
}

type fakeObject struct {
	tpm  *fakeTPM
	name []byte
}

func (o *fakeObject) Persist(handle uint32) error {
	if _, ok := o.tpm.handles[handle]; ok {
		return sixtpm.ErrOccupied
	}
	o.tpm.handles[handle] = o.name
	return nil
}
func (o *fakeObject) Release()           {}
func (o *fakeObject) ObjectName() []byte { return o.name }

func (f *fakeTPM) Name(handle uint32) ([]byte, bool, error) {
	n, ok := f.handles[handle]
	return n, ok, nil
}
func (f *fakeTPM) Prepare(sixtpm.Policy) (launchObject, error) {
	if f.refuse != nil {
		return nil, f.refuse
	}
	f.made++
	return &fakeObject{tpm: f, name: []byte{0, 11, byte(f.made)}}, nil
}
func (f *fakeTPM) Remove(handle uint32, name []byte) error {
	current, ok := f.handles[handle]
	if !ok {
		return nil
	}
	if !bytes.Equal(current, name) {
		return sixtpm.ErrForeignObject
	}
	delete(f.handles, handle)
	return nil
}
func (f *fakeTPM) Close() error { return nil }

type launchLab struct {
	t       *testing.T
	tpm     *fakeTPM
	wal     string
	dirs    StageDirs
	bridge  string
	m       Manifest
	fixture LaunchFixture
}

func newLaunchLab(t *testing.T) *launchLab {
	t.Helper()
	root := t.TempDir()
	lab := &launchLab{t: t, tpm: &fakeTPM{handles: map[uint32][]byte{}}, wal: filepath.Join(root, "wal", "deployment.json"),
		dirs: StageDirs{ESP: filepath.Join(root, "esp")}, bridge: filepath.Join(root, "bridge")}
	for _, d := range []string{filepath.Dir(lab.wal), lab.dirs.ESP, lab.bridge, filepath.Join(root, "pcr")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	kernel := []byte("six kernelcache")
	sum := sha256.Sum256(kernel)
	os.WriteFile(filepath.Join(lab.dirs.ESP, "kernelcache-next.efi"), kernel, 0o644)
	os.WriteFile(filepath.Join(root, "pcr", "7"), []byte(strings.Repeat("AB", 32)+"\n"), 0o644)
	lab.m = Manifest{Version: "v418", RootFSVerityHash: strings.Repeat("c", 64), KernelcacheHash: hex.EncodeToString(sum[:])}
	lab.fixture = LaunchFixture{SchemaVersion: 1, ReleaseVersion: "v418", Kernelcache: lab.m.KernelcacheHash,
		PCR9Event: strings.Repeat("1", 64), PCR10Event: strings.Repeat("2", 64), PCR11Event: strings.Repeat("3", 64)}
	lab.save(func(d *deployment.Deployment) {})
	lab.selector(BootState{Target: "active"})
	oldOpen, oldFault, oldPCR := openLaunchDevice, sixLaunchFault, sixtpm.PCRDirectory
	openLaunchDevice = func() (launchDevice, error) { return lab.tpm, nil }
	sixtpm.PCRDirectory = filepath.Join(root, "pcr")
	t.Cleanup(func() { openLaunchDevice, sixLaunchFault, sixtpm.PCRDirectory = oldOpen, oldFault, oldPCR })
	return lab
}

func (l *launchLab) save(change func(*deployment.Deployment)) {
	l.t.Helper()
	d := deployment.New("lab", "v372")
	change(d)
	if err := d.Save(l.wal); err != nil {
		l.t.Fatal(err)
	}
}

func (l *launchLab) selector(b BootState) {
	l.t.Helper()
	if err := WriteBootState(filepath.Join(l.dirs.ESP, "boot-state"), b); err != nil {
		l.t.Fatal(err)
	}
}

func (l *launchLab) arm() {
	l.save(func(d *deployment.Deployment) {
		d.Deploy("v418")
		d.RootFS.PendingHash = l.m.RootFSVerityHash
	})
	l.selector(BootState{Target: "next", Trial: true, Attempts: 3})
}

func (l *launchLab) prepare() error {
	return prepareSIXLaunch(l.wal, l.dirs, l.bridge, l.m, l.fixture)
}

func (l *launchLab) journal() (launchJournal, bool) {
	l.t.Helper()
	j, ok, err := readLaunchJournal(l.bridge)
	if err != nil {
		l.t.Fatal(err)
	}
	return j, ok
}

func (l *launchLab) reconcile() {
	l.t.Helper()
	if err := ReconcileSIXLaunch(l.wal, l.dirs, l.bridge); err != nil {
		l.t.Fatal(err)
	}
}

func (l *launchLab) selectorIs(want BootState) {
	l.t.Helper()
	got, err := ReadBootState(filepath.Join(l.dirs.ESP, "boot-state"))
	if err != nil || got != want {
		l.t.Fatalf("selector %+v, want %+v (%v)", got, want, err)
	}
}

var errKilled = errors.New("killed")

func killAt(step string) {
	sixLaunchFault = func(s string) error {
		if s == step {
			return errKilled
		}
		return nil
	}
}

func TestSIXLaunchIsRecordedBeforeItIsKeptAndCommitsAfterTheSelector(t *testing.T) {
	lab := newLaunchLab(t)
	if err := lab.prepare(); err != nil {
		t.Fatal(err)
	}
	j, ok := lab.journal()
	if !ok || j.State != "persisted" || j.Release != "v418" || j.Kernelcache != lab.m.KernelcacheHash {
		t.Fatalf("journal %+v", j)
	}
	if hex.EncodeToString(lab.tpm.handles[SIXLaunchHandle]) != j.Name {
		t.Fatal("the handle does not hold the recorded object")
	}
	lab.selectorIs(BootState{Target: "active"})
	lab.arm()
	if err := commitSIXLaunch(lab.bridge); err != nil {
		t.Fatal(err)
	}
	if j, _ := lab.journal(); j.State != "committed" {
		t.Fatalf("journal %+v", j)
	}
}

func TestSIXLaunchRefusesAnOccupiedHandle(t *testing.T) {
	lab := newLaunchLab(t)
	foreign := []byte("someone else")
	lab.tpm.handles[SIXLaunchHandle] = foreign
	if err := lab.prepare(); !errors.Is(err, sixtpm.ErrOccupied) {
		t.Fatalf("prepare: %v", err)
	}
	if _, ok := lab.journal(); ok {
		t.Fatal("a refused stage left a journal")
	}
	if !bytes.Equal(lab.tpm.handles[SIXLaunchHandle], foreign) || lab.tpm.made != 0 {
		t.Fatal("the foreign object was touched")
	}
	lab.selectorIs(BootState{Target: "active"})
}

func TestSIXLaunchLeavesEverythingWhenTheOwnerRefuses(t *testing.T) {
	lab := newLaunchLab(t)
	lab.tpm.refuse = errors.New("owner authorization required")
	if err := lab.prepare(); err == nil {
		t.Fatal("prepare passed")
	}
	if _, ok := lab.journal(); ok || len(lab.tpm.handles) != 0 {
		t.Fatal("a refused stage changed state")
	}
	lab.selectorIs(BootState{Target: "active"})
}

func TestSIXLaunchRecoversFromEveryInterruptedStage(t *testing.T) {
	t.Run("after the journal", func(t *testing.T) {
		lab := newLaunchLab(t)
		killAt("journal")
		if err := lab.prepare(); err != errKilled {
			t.Fatal(err)
		}
		if _, ok := lab.tpm.handles[SIXLaunchHandle]; ok {
			t.Fatal("the object was kept before the kill point")
		}
		lab.reconcile()
		if _, ok := lab.journal(); ok {
			t.Fatal("the journal survived")
		}
	})
	t.Run("after the object is kept", func(t *testing.T) {
		lab := newLaunchLab(t)
		killAt("persist")
		if err := lab.prepare(); err != errKilled {
			t.Fatal(err)
		}
		if j, _ := lab.journal(); j.State != "pending" {
			t.Fatalf("journal %+v", j)
		}
		lab.reconcile()
		if _, ok := lab.tpm.handles[SIXLaunchHandle]; ok {
			t.Fatal("an authorization nothing boots was left behind")
		}
		if _, ok := lab.journal(); ok {
			t.Fatal("the journal survived")
		}
		lab.selectorIs(BootState{Target: "active"})
	})
	t.Run("after the selector is armed", func(t *testing.T) {
		lab := newLaunchLab(t)
		if err := lab.prepare(); err != nil {
			t.Fatal(err)
		}
		lab.arm()
		killAt("selector")
		if err := commitSIXLaunch(lab.bridge); err != errKilled {
			t.Fatal(err)
		}
		lab.reconcile()
		if j, _ := lab.journal(); j.State != "committed" {
			t.Fatalf("journal %+v", j)
		}
		if _, ok := lab.tpm.handles[SIXLaunchHandle]; !ok {
			t.Fatal("the armed trial lost its authorization")
		}
		lab.selectorIs(BootState{Target: "next", Trial: true, Attempts: 3})
	})
}

func TestSIXLaunchIsRemovedAfterTheTrialReturnsToLinux(t *testing.T) {
	lab := newLaunchLab(t)
	if err := lab.prepare(); err != nil {
		t.Fatal(err)
	}
	lab.arm()
	if err := commitSIXLaunch(lab.bridge); err != nil {
		t.Fatal(err)
	}
	lab.save(func(d *deployment.Deployment) {})
	lab.selector(BootState{Target: "active"})
	lab.reconcile()
	if _, ok := lab.tpm.handles[SIXLaunchHandle]; ok {
		t.Fatal("the exhausted trial kept its authorization")
	}
	if _, ok := lab.journal(); ok {
		t.Fatal("the journal survived")
	}
}

func TestSIXLaunchOfARunningSIXIsKept(t *testing.T) {
	lab := newLaunchLab(t)
	if err := lab.prepare(); err != nil {
		t.Fatal(err)
	}
	lab.arm()
	lab.save(func(d *deployment.Deployment) { d.RootFS.Current = "v418" })
	lab.selector(BootState{Target: "active"})
	lab.reconcile()
	if _, ok := lab.tpm.handles[SIXLaunchHandle]; !ok {
		t.Fatal("a running SIX lost its authorization")
	}
	if j, ok := lab.journal(); !ok || j.State != "committed" {
		t.Fatalf("journal %+v", j)
	}
}

func TestSIXLaunchDoesNotTouchAnUnrelatedLinuxTrial(t *testing.T) {
	lab := newLaunchLab(t)
	killAt("persist")
	if err := lab.prepare(); err != errKilled {
		t.Fatal(err)
	}
	lab.save(func(d *deployment.Deployment) {
		d.Deploy("v375")
		d.RootFS.PendingHash = strings.Repeat("d", 64)
	})
	linux := BootState{Target: "next", Trial: true, Attempts: 3}
	lab.selector(linux)
	lab.reconcile()
	lab.selectorIs(linux)
	if _, ok := lab.tpm.handles[SIXLaunchHandle]; ok {
		t.Fatal("the orphan authorization stayed")
	}
}

func TestSIXLaunchCancelDisarmsBeforeItRemoves(t *testing.T) {
	lab := newLaunchLab(t)
	if err := lab.prepare(); err != nil {
		t.Fatal(err)
	}
	lab.arm()
	if err := commitSIXLaunch(lab.bridge); err != nil {
		t.Fatal(err)
	}
	j, ok, err := beginSIXLaunchCancel(lab.bridge)
	if err != nil || !ok {
		t.Fatal(err)
	}
	lab.reconcile()
	if _, held := lab.tpm.handles[SIXLaunchHandle]; !held {
		t.Fatal("the authorization went before the selector was disarmed")
	}
	lab.save(func(d *deployment.Deployment) {})
	lab.selector(BootState{Target: "active"})
	killAt("disarmed")
	if err := finishSIXLaunchCancel(lab.bridge, j); err != errKilled {
		t.Fatal(err)
	}
	if _, held := lab.tpm.handles[SIXLaunchHandle]; !held {
		t.Fatal("the kill point is after the removal")
	}
	lab.reconcile()
	if _, held := lab.tpm.handles[SIXLaunchHandle]; held {
		t.Fatal("recovery left the cancelled authorization")
	}
	if _, ok := lab.journal(); ok {
		t.Fatal("the journal survived")
	}
}

func TestSIXLaunchCancelLeavesAForeignObject(t *testing.T) {
	lab := newLaunchLab(t)
	if err := lab.prepare(); err != nil {
		t.Fatal(err)
	}
	j, _, err := beginSIXLaunchCancel(lab.bridge)
	if err != nil {
		t.Fatal(err)
	}
	foreign := []byte("someone else")
	lab.tpm.handles[SIXLaunchHandle] = foreign
	if err := finishSIXLaunchCancel(lab.bridge, j); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(lab.tpm.handles[SIXLaunchHandle], foreign) {
		t.Fatal("the foreign object was removed")
	}
}

func TestLaunchFixtureIsBoundToTheSignedRelease(t *testing.T) {
	lab := newLaunchLab(t)
	good := `{"schema_version":1,"release_version":"v418","kernelcache_sha256":"` + lab.m.KernelcacheHash +
		`","pcr9_event_sha256":"` + strings.Repeat("1", 64) + `","pcr10_event_sha256":"` + strings.Repeat("2", 64) +
		`","pcr11_event_sha256":"` + strings.Repeat("3", 64) + `"}`
	f, err := parseLaunchFixture([]byte(good), lab.m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.policy(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"another release":     strings.Replace(good, "v418", "v419", 1),
		"another kernelcache": strings.Replace(good, lab.m.KernelcacheHash, strings.Repeat("9", 64), 1),
		"another schema":      strings.Replace(good, `"schema_version":1`, `"schema_version":2`, 1),
	} {
		if _, err := parseLaunchFixture([]byte(bad), lab.m); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	f.PCR9Event = strings.Repeat("A", 64)
	if _, err := f.policy(); err == nil {
		t.Fatal("an uppercase digest was accepted")
	}
}
