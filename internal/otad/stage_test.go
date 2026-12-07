package otad

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirkobrombin/atomloops/internal/deployment"
	"github.com/mirkobrombin/atomloops/internal/trust"
)

func sha256hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// stageServer builds the full two-tier release: a root-signed signing cert, a
// manifest signed by that signing key, and the two artifacts. Returns the base URL
// and the ROOT public key the daemon embeds. tamperManifestSig breaks the manifest
// signature to exercise rejection.
func stageServer(t *testing.T, tamperManifestSig bool) (string, []byte) {
	t.Helper()
	return stageServerWithKernel(t, tamperManifestSig, "")
}

func stageServerWithKernel(t *testing.T, tamperManifestSig bool, kernelRelease string) (string, []byte) {
	t.Helper()
	return stageServerWithRootTreeCheck(t, tamperManifestSig, kernelRelease, nil)
}

func stageServerWithRootTreeCheck(t *testing.T, tamperManifestSig bool, kernelRelease string, check func()) (string, []byte) {
	t.Helper()
	rootfs := []byte("EROFS rootfs image v2 contents")
	kernel := []byte("UKI kernelcache v2 contents")

	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	signPub, signPriv, _ := ed25519.GenerateKey(rand.Reader)

	// Root-signed signing cert (v1), valid for a year.
	cert := trust.SigningCert{
		Version:       1,
		SigningPubkey: base64.StdEncoding.EncodeToString(signPub),
		IssuedAt:      "2026-01-01T00:00:00Z",
		NotAfter:      "2099-01-01T00:00:00Z",
	}
	certBytes, _ := json.Marshal(cert)
	certSig := ed25519.Sign(rootPriv, certBytes)

	mux := http.NewServeMux()
	mux.HandleFunc("/rootfs", func(w http.ResponseWriter, r *http.Request) { w.Write(rootfs) })
	mux.HandleFunc("/kernelcache", func(w http.ResponseWriter, r *http.Request) { w.Write(kernel) })
	rootfsHashTree := []byte("dm-verity hash tree for rootfs v2")
	kernelSig := []byte("ed25519 signature over kernelcache v2")
	mux.HandleFunc("/rootfs-hashtree", func(w http.ResponseWriter, r *http.Request) {
		if check != nil {
			check()
		}
		w.Write(rootfsHashTree)
	})
	mux.HandleFunc("/kernelcache-sig", func(w http.ResponseWriter, r *http.Request) { w.Write(kernelSig) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	m := Manifest{
		Version:            "v2",
		KernelRelease:      kernelRelease,
		MinVersion:         "v1",
		RootFSURL:          srv.URL + "/rootfs",
		RootFSHash:         sha256hex(rootfs),
		KernelcacheURL:     srv.URL + "/kernelcache",
		KernelcacheHash:    sha256hex(kernel),
		RootFSHashTreeURL:  srv.URL + "/rootfs-hashtree",
		RootFSHashTreeHash: sha256hex(rootfsHashTree),
		KernelcacheSigURL:  srv.URL + "/kernelcache-sig",
		KernelcacheSigHash: sha256hex(kernelSig),
	}
	mData, _ := json.Marshal(m)
	mSig := ed25519.Sign(signPriv, mData) // signed by the SIGNING key
	if tamperManifestSig {
		mSig[0] ^= 0xFF
	}

	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) { w.Write(mData) })
	mux.HandleFunc("/manifest.json.sig", func(w http.ResponseWriter, r *http.Request) { w.Write(mSig) })
	mux.HandleFunc("/signing-cert.json", func(w http.ResponseWriter, r *http.Request) { w.Write(certBytes) })
	mux.HandleFunc("/signing-cert.json.sig", func(w http.ResponseWriter, r *http.Request) { w.Write(certSig) })
	return srv.URL, rootPub
}

func newWALFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "deployment.json")
	if err := deployment.New("dev-1", "v1").Save(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStageEndToEnd(t *testing.T) {
	base, rootPub := stageServer(t, false)
	wal := newWALFile(t)
	dirs := StageDirs{Rootfs: filepath.Join(t.TempDir(), "rootfs"), ESP: filepath.Join(t.TempDir(), "esp")}

	msg, err := Stage(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs)
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirs.Rootfs, "rootfs-next.erofs")); err != nil {
		t.Errorf("rootfs not staged: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirs.ESP, "kernelcache-next.efi")); err != nil {
		t.Errorf("kernelcache not staged: %v", err)
	}
	d, _ := deployment.Load(wal)
	if d.RootFS.Pending != "v2" || d.RootFS.BootAttempts != 3 {
		t.Fatalf("WAL not marked pending: %+v (%s)", d.RootFS, msg)
	}
	// The ESP boot-state was armed to boot -next.
	bs, _ := ReadBootState(filepath.Join(dirs.ESP, "boot-state"))
	if bs.Target != "next" || !bs.Trial {
		t.Errorf("boot-state not armed: %+v", bs)
	}
}

func TestStageAnchorFailureKeepsBootState(t *testing.T) {
	base, rootPub := stageServer(t, false)
	wal := newWALFile(t)
	dirs := StageDirs{Rootfs: t.TempDir(), ESP: t.TempDir()}
	state := filepath.Join(dirs.ESP, "boot-state")
	if err := SyncBootState(wal, dirs); err != nil {
		t.Fatal(err)
	}
	before := make(map[string][]byte)
	for _, path := range []string{wal, wal + deployment.BakSuffix, state} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = data
	}
	if err := os.WriteFile(filepath.Join(dirs.Rootfs, "release"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := Stage(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs)
	if err == nil || !strings.Contains(err.Error(), "keeping its signed manifest") {
		t.Fatalf("Stage must report the anchor write failure, got %v", err)
	}
	for path, want := range before {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("stage changed %s despite anchor failure", filepath.Base(path))
		}
	}
}

func TestStageExpectedManifest(t *testing.T) {
	base, rootPub := stageServer(t, false)
	resp, err := http.Get(base + "/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}

	wal := newWALFile(t)
	dirs := StageDirs{Rootfs: filepath.Join(t.TempDir(), "rootfs"), ESP: filepath.Join(t.TempDir(), "esp")}
	if _, err := StageExpectedManifest(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs, sha256hex(manifest)); err != nil {
		t.Fatalf("StageExpectedManifest matching digest: %v", err)
	}

	wal = newWALFile(t)
	dirs = StageDirs{Rootfs: filepath.Join(t.TempDir(), "rootfs"), ESP: filepath.Join(t.TempDir(), "esp")}
	if _, err := StageExpectedManifest(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "manifest changed since update check") {
		t.Fatalf("StageExpectedManifest wrong digest = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirs.Rootfs, "rootfs-next.erofs")); !os.IsNotExist(err) {
		t.Fatalf("wrong manifest digest staged rootfs: %v", err)
	}
}

func TestStageRejectsBadSignature(t *testing.T) {
	base, rootPub := stageServer(t, true) // tampered manifest signature
	wal := newWALFile(t)
	dirs := StageDirs{Rootfs: filepath.Join(t.TempDir(), "rootfs"), ESP: filepath.Join(t.TempDir(), "esp")}

	if _, err := Stage(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs); err == nil {
		t.Fatal("Stage must reject a bad manifest signature")
	}
	d, _ := deployment.Load(wal)
	if d.HasPending() {
		t.Errorf("rejected update still marked the WAL pending: %+v", d.RootFS)
	}
}

func TestStageRejectsWrongRoot(t *testing.T) {
	base, _ := stageServer(t, false)
	wal := newWALFile(t)
	dirs := StageDirs{Rootfs: filepath.Join(t.TempDir(), "r"), ESP: filepath.Join(t.TempDir(), "e")}
	// A different root key than the one that signed the cert: cert verify must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Stage(context.Background(), wal, base+"/manifest.json", "", otherPub, dirs); err == nil {
		t.Fatal("Stage must reject a cert not signed by the trusted root")
	}
}

func TestStageRefusesDowngrade(t *testing.T) {
	base, rootPub := stageServer(t, false)
	wal := filepath.Join(t.TempDir(), "deployment.json")
	if err := deployment.New("dev-1", "v5").Save(wal); err != nil {
		t.Fatal(err)
	}
	dirs := StageDirs{Rootfs: filepath.Join(t.TempDir(), "r"), ESP: filepath.Join(t.TempDir(), "e")}
	if _, err := Stage(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs); err == nil {
		t.Fatal("Stage must refuse a downgrade (v2 < installed v5)")
	}
	d, _ := deployment.Load(wal)
	if d.HasPending() {
		t.Errorf("refused downgrade still marked pending: %+v", d.RootFS)
	}
}

func TestVersionNumTail(t *testing.T) {
	if n, ok := versionNum("v43"); !ok || n != 43 {
		t.Errorf("versionNum(v43) = %d,%v", n, ok)
	}
	if !isDowngrade("v2", "v5") || isDowngrade("v6", "v5") || isDowngrade("x", "y") {
		t.Error("isDowngrade wrong")
	}
}

func TestVersionNumCases(t *testing.T) {
	cases := []struct {
		in string
		n  int
		ok bool
	}{
		{"v1", 1, true}, {"v2", 2, true}, {"v10", 10, true},
		{"2026.07", 7, true}, {"stable-3", 3, true},
		{"latest", 0, false}, {"", 0, false}, {"v", 0, false},
	}
	for _, c := range cases {
		n, ok := versionNum(c.in)
		if n != c.n || ok != c.ok {
			t.Errorf("versionNum(%q) = (%d,%v), want (%d,%v)", c.in, n, ok, c.n, c.ok)
		}
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"v2", "v1", true}, {"v10", "v9", true}, {"v1", "v2", false}, {"v2", "v2", false}, {"stable", "stable", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestStageSIXKeepsTheActiveLinuxSlot(t *testing.T) {
	for _, tc := range []struct {
		name, kernel                                          string
		pending, armed, badSignature, disabled, local, tamper bool
		wantError                                             string
	}{
		{name: "valid", kernel: "SIX-0.1-DEVELOPMENT"},
		{name: "private local release", kernel: "SIX-0.1-DEVELOPMENT", local: true},
		{name: "private local tampering", kernel: "SIX-0.1-DEVELOPMENT", local: true, tamper: true, wantError: "sha256"},
		{name: "other kernel", kernel: "7.3.5", wantError: "does not carry a SIX kernel"},
		{name: "pending update", kernel: "SIX-0.1-DEVELOPMENT", pending: true, wantError: "become stable"},
		{name: "armed trial", kernel: "SIX-0.1-DEVELOPMENT", armed: true, wantError: "another boot trial"},
		{name: "bad signature", kernel: "SIX-0.1-DEVELOPMENT", badSignature: true, wantError: "signature"},
		{name: "disabled", kernel: "SIX-0.1-DEVELOPMENT", disabled: true, wantError: "opt-in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, rootPub := stageServerWithKernel(t, tc.badSignature, tc.kernel)
			wal := newWALFile(t)
			dirs := StageDirs{Rootfs: t.TempDir(), ESP: t.TempDir()}
			state := filepath.Join(dirs.ESP, "boot-state")
			active := map[string]string{
				filepath.Join(dirs.Rootfs, "rootfs-active.erofs"):     "Linux root",
				filepath.Join(dirs.Rootfs, "rootfs-active.hash"):      "Linux hash tree",
				filepath.Join(dirs.ESP, "kernelcache-active.efi"):     "Linux kernel",
				filepath.Join(dirs.ESP, "kernelcache-active.efi.sig"): "Linux signature",
			}
			for path, value := range active {
				if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.pending {
				d, err := deployment.Load(wal)
				if err != nil {
					t.Fatal(err)
				}
				d.Deploy("v3")
				if err := d.Save(wal); err != nil {
					t.Fatal(err)
				}
			}
			boot := BootState{Target: "active"}
			if tc.armed {
				boot = BootState{Target: "next", Trial: true, Attempts: 2}
			}
			if err := WriteBootState(state, boot); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(wal)
			if err != nil {
				t.Fatal(err)
			}
			bridgeDir := t.TempDir()
			if !tc.disabled {
				writeFile(t, filepath.Join(bridgeDir, "enabled"), "")
			}
			manifest := base + "/manifest.json"
			if tc.local {
				local := t.TempDir()
				for source, name := range map[string]string{
					"manifest.json": "manifest.json", "manifest.json.sig": "manifest.json.sig",
					"signing-cert.json": "signing-cert.json", "signing-cert.json.sig": "signing-cert.json.sig",
					"rootfs": "rootfs.erofs", "rootfs-hashtree": "rootfs.hash",
					"kernelcache": "kernelcache.efi", "kernelcache-sig": "kernelcache.efi.sig",
				} {
					if _, err := FetchTo(context.Background(), base+"/"+source, filepath.Join(local, name)); err != nil {
						t.Fatal(err)
					}
				}
				if tc.tamper {
					writeFile(t, filepath.Join(local, "rootfs.erofs"), "untrusted bytes")
				}
				manifest = fileScheme + filepath.Join(local, "manifest.json")
			}
			_, err = StageSIX(context.Background(), wal, manifest, "", rootPub, dirs, bridgeDir)
			for path, value := range active {
				actual, readErr := os.ReadFile(path)
				if readErr != nil || string(actual) != value {
					t.Fatalf("active path changed: %q %v", actual, readErr)
				}
			}
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("got %v, want %q", err, tc.wantError)
				}
				after, readErr := os.ReadFile(wal)
				if readErr != nil || !bytes.Equal(before, after) {
					t.Fatalf("WAL changed after refusal: %v", readErr)
				}
				bs, readErr := ReadBootState(state)
				if readErr != nil || bs != boot {
					t.Fatalf("selector changed after refusal: %+v %v", bs, readErr)
				}
				if _, readErr := os.Stat(filepath.Join(dirs.Rootfs, "rootfs-next.erofs")); !os.IsNotExist(readErr) {
					t.Fatalf("refused trial staged a root: %v", readErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			d, err := deployment.Load(wal)
			if err != nil || d.RootFS.Pending != "v2" || d.RootFS.LastKnownGood != "v1" {
				t.Fatalf("bad trial state: %+v %v", d, err)
			}
			bs, err := ReadBootState(state)
			if err != nil || bs != (BootState{Target: "next", Trial: true, Attempts: 3}) {
				t.Fatalf("bad boot selector: %+v %v", bs, err)
			}
			if _, err := Stage(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs); err == nil ||
				!strings.Contains(err.Error(), "SIX trial") {
				t.Fatalf("regular update replaced pending SIX trial: %v", err)
			}
			digest, err := os.ReadFile(filepath.Join(bridgeDir, "staged"))
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifySHA256(filepath.Join(dirs.ESP, "kernelcache-next.efi"), strings.TrimSpace(string(digest))); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(bridgeDir, "enabled")); err != nil {
				t.Fatal(err)
			}
			cmdline := filepath.Join(t.TempDir(), "cmdline")
			writeFile(t, cmdline, "six.root_anchor=1 sing.roothash=trial atom.version=v2")
			restore := SetBootedCmdlinePath(cmdline)
			defer restore()
			if _, err := CancelSIX(wal, dirs, bridgeDir); err == nil {
				t.Fatal("canceled the running trial")
			}
			writeFile(t, cmdline, "six.root_anchor=1 sing.roothash=original atom.version=v1")
			if _, err := CancelSIX(wal, dirs, bridgeDir); err != nil {
				t.Fatal(err)
			}
			d, err = deployment.Load(wal)
			if err != nil || d.HasPending() || d.RootFS.Current != "v1" {
				t.Fatalf("canceled trial still pending: %+v %v", d, err)
			}
			writeFile(t, filepath.Join(bridgeDir, "enabled"), "")
			if _, err := StageSIX(context.Background(), wal, manifest, "", rootPub, dirs, bridgeDir); err != nil {
				t.Fatal(err)
			}
			bs, err = ReadBootState(state)
			if err != nil || bs != (BootState{Target: "active"}) {
				t.Fatalf("bridge rearmed after rollback: %+v %v", bs, err)
			}
		})
	}
}

func TestStageSIXHTTPProgress(t *testing.T) {
	wal := newWALFile(t)
	dirs := StageDirs{Rootfs: t.TempDir(), ESP: t.TempDir()}
	bridge := t.TempDir()
	progress := filepath.Join(bridge, "progress")
	writeFile(t, filepath.Join(bridge, "enabled"), "")
	writeFile(t, progress, "21\n")
	selector := filepath.Join(dirs.ESP, "boot-state")
	if err := WriteBootState(selector, BootState{Target: "active"}); err != nil {
		t.Fatal(err)
	}

	seen := make(chan string, 1)
	base, rootPub := stageServerWithRootTreeCheck(t, false, "SIX-0.1-DEVELOPMENT", func() {
		data, err := os.ReadFile(progress)
		if err != nil {
			t.Error(err)
		}
		boot, err := ReadBootState(selector)
		if err != nil || boot != (BootState{Target: "active"}) {
			t.Errorf("selector during download: %+v, %v", boot, err)
		}
		select {
		case seen <- string(data):
		default:
		}
	})
	if _, err := StageSIX(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs, bridge); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-seen:
		if got != "99\n" {
			t.Fatalf("download progress = %q", got)
		}
	default:
		t.Fatal("rootfs tree was not fetched")
	}
	if _, err := os.Stat(progress); !os.IsNotExist(err) {
		t.Fatalf("progress left after staging: %v", err)
	}
	boot, err := ReadBootState(selector)
	if err != nil || boot != (BootState{Target: "next", Trial: true, Attempts: 3}) {
		t.Fatalf("selector after staging: %+v, %v", boot, err)
	}
}

func TestStageReplacesAStaleKernelcacheThatLeavesNoRoom(t *testing.T) {
	base, rootPub := stageServer(t, false)
	wal := newWALFile(t)
	dirs := StageDirs{Rootfs: filepath.Join(t.TempDir(), "rootfs"), ESP: filepath.Join(t.TempDir(), "esp")}
	if err := os.MkdirAll(dirs.ESP, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := bytes.Repeat([]byte("s"), 1<<20)
	if err := os.WriteFile(filepath.Join(dirs.ESP, "kernelcache-next.efi"), stale, 0o644); err != nil {
		t.Fatal(err)
	}
	budget := int64(len(stale)) + 20
	old := freeSpace
	freeSpace = func(dir string) (int64, error) {
		if dir != dirs.ESP {
			return 1 << 40, nil
		}
		var used int64
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if info, err := e.Info(); err == nil {
				used += info.Size()
			}
		}
		return budget - used, nil
	}
	t.Cleanup(func() { freeSpace = old })

	if _, err := Stage(context.Background(), wal, base+"/manifest.json", "", rootPub, dirs); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dirs.ESP, "kernelcache-next.efi"))
	if err != nil || bytes.Equal(got, stale) {
		t.Fatalf("stale kernelcache not replaced: %v", err)
	}
}
