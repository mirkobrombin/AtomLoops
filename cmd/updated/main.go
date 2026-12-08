// Command updated is the Atom Loops update agent. It checks the signed update feed
// given with --feed or --channels, verifies the chain root -> signing-cert -> manifest, compares
// the advertised version against the installed one, and reports a small Status the
// desktop shell consumes (the dock update icon + the Store "Aggiornamenti" tab) over a
// local unix socket. Nothing is trusted by transport: a forged feed is rejected by
// signature, so the manifest may live on any cheap/static host. `updated serve`
// checks once at startup, and a dedicated .timer keeps the status fresh.
//
//	updated check --feed URL [--current V]              one-shot: print status JSON
//	updated poll  --feed URL --state P                  check + write state
//	updated serve --feed URL --socket P --state P       socket responder for the UI
//	updated apply-live [--check]                        switch to the staged update without a reboot
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "embed"

	"github.com/mirkobrombin/atomloops/internal/defaults"
	"github.com/mirkobrombin/atomloops/internal/otad"
	"github.com/mirkobrombin/atomloops/internal/sealedlog"
	"github.com/mirkobrombin/atomloops/internal/trust"
)

// Committed root.pub is a dev placeholder; the deployment build injects its real
// trust root over this file before compiling (see os atomloops.mk).
//
//go:embed root.pub
var rootPub []byte

// defaultWAL is the deployment WAL on the system partition, beside the rootfs slot
// files it describes. It must stay the same file atomd promotes from and the
// initramfs reads at boot: a stager writing one WAL and a promoter reading another
// means a staged update is never seen.
const defaultWAL = "/boot/rootfs/deployment.json"

// Status is the shape the UI polls. State drives the dock icon:
// idle (no badge) | available (download badge) | downloading (progress bar) |
// ready (green check, offer reboot) | error.
type Status struct {
	State           string          `json:"state"`
	Current         string          `json:"current"`
	Latest          string          `json:"latest"`
	ProductName     string          `json:"product_name,omitempty"`
	ProductVersion  string          `json:"product_version,omitempty"`
	ProductBuild    string          `json:"product_build,omitempty"`
	ConsentToken    string          `json:"consent_token,omitempty"`
	Percent         int             `json:"percent"`
	Error           string          `json:"error,omitempty"`
	LoaderAvailable int             `json:"loader_available,omitempty"`
	Live            *otad.LiveOffer `json:"live,omitempty"`
	Tag             string          `json:"tag,omitempty"`
	HeldUntil       int64           `json:"held_until,omitempty"`
	manifestSHA256  string
	retryable       bool
}

type transientFeedError struct{ err error }

func (e transientFeedError) Error() string { return e.err.Error() }
func (e transientFeedError) Unwrap() error { return e.err }

func clientStatus(status Status) Status {
	status.ConsentToken = ""
	if status.State != "available" || status.manifestSHA256 == "" {
		return status
	}
	sum := sha256.Sum256([]byte("atomloops-update-consent-v1:" + status.manifestSHA256))
	status.ConsentToken = hex.EncodeToString(sum[:])
	return status
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: updated check|poll|serve ...")
		os.Exit(2)
	}
	set, err := defaults.For("updated", os.Args[1], otad.Arch(runtime.GOARCH))
	if err != nil {
		fmt.Fprintf(os.Stderr, "updated: defaults: %v\n", err)
		os.Exit(1)
	}
	if set.Skip {
		return
	}
	os.Args = append(append([]string{os.Args[0], os.Args[1]}, set.Arguments...), os.Args[2:]...)
	switch os.Args[1] {
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		feed := fs.String("feed", "", "update feed base URL")
		cur := fs.String("current", "", "installed version (default: read deployment)")
		wal := fs.String("wal", defaultWAL, "deployment WAL path")
		chSpec, chFile := channelFlags(fs)
		fs.Parse(os.Args[2:])
		c := cfg{feed: *feed, channels: resolveChannels(fs, *chSpec, *chFile)}
		requireFeed(c)
		st := check(c.feedURL(), *cur, *wal)
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		if st.State == "error" {
			os.Exit(1)
		}
	case "poll":
		fs := flag.NewFlagSet("poll", flag.ExitOnError)
		feed := fs.String("feed", "", "update feed base URL")
		cur := fs.String("current", "", "installed version (default: read deployment)")
		state := fs.String("state", "/run/updated/status.json", "status file the UI reads")
		fs.Bool("no-fetch", false, "deprecated; polling never downloads")
		wal := fs.String("wal", defaultWAL, "deployment WAL path")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot staging dir")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP kernelcache staging dir")
		firmwareDir := fs.String("firmware-dir", "/boot/firmware", "firmware add-on track staging dir")
		stageLock := fs.String("stage-lock", "/run/updated-stage.lock", "cross-process update staging lock")
		chSpec, chFile := channelFlags(fs)
		policy, seen := holdFlags(fs)
		fs.Parse(os.Args[2:])
		c := cfg{feed: *feed, current: *cur, state: *state, wal: *wal, rootfsDir: *rootfsDir, espDir: *espDir, firmwareDir: *firmwareDir, stageLock: *stageLock, channels: resolveChannels(fs, *chSpec, *chFile), policy: *policy, seen: *seen}
		requireFeed(c)
		statuses := statusStore{statePath: c.state}
		st, err := statuses.publishPoll(pollOnce(c))
		if err != nil {
			fmt.Fprintf(os.Stderr, "updated: write state %s: %v\n", c.state, err)
		}
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		if st.State == "error" {
			os.Exit(1)
		}
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		feed := fs.String("feed", "", "update feed base URL")
		sock := fs.String("socket", "/run/updated.sock", "unix socket for the UI")
		cur := fs.String("current", "", "installed version (default: read deployment)")
		state := fs.String("state", "/run/updated/status.json", "status file written by `updated poll`")
		wal := fs.String("wal", defaultWAL, "deployment WAL path")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot staging dir")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP kernelcache staging dir")
		firmwareDir := fs.String("firmware-dir", "/boot/firmware", "firmware add-on track staging dir")
		stageLock := fs.String("stage-lock", "/run/updated-stage.lock", "cross-process update staging lock")
		history := fs.String("history", defaultHistory, "installed version history")
		livePCR := fs.Int("live-pcr", 0, "TPM PCR a live swap is measured into (0: none)")
		loaderAuto := fs.String("loader-auto", defaultLoaderAuto, "file whose presence lets updated stage new loaders on its own")
		autoDownloadOff := fs.String("auto-download-off", defaultAutoDownloadOff, "file whose presence stops updated from downloading offered updates on its own")
		neighbours := neighbourFlags(fs)
		chSpec, chFile := channelFlags(fs)
		policy, seen := holdFlags(fs)
		fs.Parse(os.Args[2:])
		c := cfg{feed: *feed, sock: *sock, current: *cur, state: *state, wal: *wal, rootfsDir: *rootfsDir, espDir: *espDir, firmwareDir: *firmwareDir, stageLock: *stageLock, history: *history, livePCR: *livePCR, channels: resolveChannels(fs, *chSpec, *chFile), policy: *policy, seen: *seen, loaderAuto: *loaderAuto, autoDownloadOff: *autoDownloadOff, neighbours: *neighbours}
		requireFeed(c)
		if err := otad.ReconcileSIXLaunch(*wal, otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir, Firmware: *firmwareDir}, "/var/lib/six-bridge"); err != nil {
			fmt.Fprintf(os.Stderr, "updated: SIX launch authorization: %v\n", err)
		}
		if err := serve(c); err != nil {
			fmt.Fprintf(os.Stderr, "updated: serve: %v\n", err)
			os.Exit(1)
		}
	case "fetch-release":
		fs := flag.NewFlagSet("fetch-release", flag.ExitOnError)
		arch := fs.String("arch", otad.Arch(runtime.GOARCH), "architecture of the release")
		feed := fs.String("feed", "", "update feed base URL (default: the --feeds entry of --arch)")
		feeds := fs.String("feeds", "", "feed per architecture as arch=url,arch=url")
		out := fs.String("out", "", "directory the verified release is written to")
		fs.Parse(os.Args[2:])
		if *out == "" {
			fmt.Fprintln(os.Stderr, "updated: fetch-release needs --out")
			os.Exit(2)
		}
		source, err := releaseFeed(*feed, *feeds, *arch)
		if err != nil {
			fmt.Fprintf(os.Stderr, "updated: fetch-release: %v\n", err)
			os.Exit(2)
		}
		if err := fetchRelease(source, *arch, *out, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "updated: fetch-release: %v\n", err)
			os.Exit(1)
		}
	case "sync-kernel":
		fs := flag.NewFlagSet("sync-kernel", flag.ExitOnError)
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot dir")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP kernelcache slot dir")
		fs.Parse(os.Args[2:])
		if err := otad.SyncBootedKernel(*rootfsDir, *espDir, rootPub); err != nil {
			fmt.Fprintf(os.Stderr, "updated: sync-kernel: %v\n", err)
			os.Exit(1)
		}
	case "apply-live":
		os.Exit(applyLiveCommand(os.Args[2:]))
	case "version":
		fs := flag.NewFlagSet("version", flag.ExitOnError)
		wal := fs.String("wal", defaultWAL, "deployment WAL path")
		fs.Parse(os.Args[2:])
		v, err := otad.InstalledVersion(*wal)
		if err != nil {
			fmt.Fprintf(os.Stderr, "updated: version: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(v)
	case "export-release":
		fs := flag.NewFlagSet("export-release", flag.ExitOnError)
		out := fs.String("out", "", "directory the release is written to")
		wal := fs.String("wal", defaultWAL, "deployment WAL path")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot dir")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP kernelcache slot dir")
		fs.Parse(os.Args[2:])
		if *out == "" {
			fmt.Fprintln(os.Stderr, "updated: export-release needs --out")
			os.Exit(2)
		}
		m, err := otad.ExportRelease(*wal, otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir}, rootPub, *out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "updated: export-release: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("release %s %s\n", m.Version, otad.ManifestArch(m.Arch))
	case "stage-six", "cancel-six":
		cmd := os.Args[1]
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		manifest := fs.String("manifest", "", "explicit signed SIX manifest URL")
		bridgeDir := fs.String("bridge-dir", "/var/lib/six-bridge", "SIX opt-in and trial state directory")
		revocation := fs.String("revocation", "", "root-signed revocation list URL")
		wal := fs.String("wal", defaultWAL, "deployment WAL path")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot staging dir")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP kernelcache staging dir")
		firmwareDir := fs.String("firmware-dir", "/boot/firmware", "firmware add-on track staging dir")
		stageLock := fs.String("stage-lock", "/run/updated-stage.lock", "cross-process update staging lock")
		fs.Parse(os.Args[2:])
		if cmd == "stage-six" && *manifest == "" {
			fmt.Fprintln(os.Stderr, "updated: stage-six needs --manifest")
			os.Exit(2)
		}
		msg, err := runSIX(cmd, *manifest, *revocation, *wal, *stageLock, *bridgeDir, otad.StageDirs{
			Rootfs: *rootfsDir, ESP: *espDir, Firmware: *firmwareDir,
		})
		otad.RecordSIXOutcome(*bridgeDir, cmd, err)
		if err != nil {
			fmt.Fprintf(os.Stderr, "updated: %s: %v\n", cmd, err)
			os.Exit(1)
		}
		fmt.Println(msg)
	case "stage-from":
		fs := flag.NewFlagSet("stage-from", flag.ExitOnError)
		from := fs.String("from", "", "release directory written by export-release or fetch-release")
		wal := fs.String("wal", defaultWAL, "deployment WAL path")
		rootfsDir := fs.String("rootfs-dir", "/boot/rootfs", "rootfs slot staging dir")
		espDir := fs.String("esp-dir", "/boot/efi/EFI/atom", "ESP kernelcache staging dir")
		firmwareDir := fs.String("firmware-dir", "", "firmware add-on track staging dir")
		stageLock := fs.String("stage-lock", "/run/updated-stage.lock", "cross-process update staging lock")
		target := fs.Bool("target", false, "the slots belong to another system, such as a mounted Key")
		fs.Parse(os.Args[2:])
		if *from == "" {
			fmt.Fprintln(os.Stderr, "updated: stage-from needs --from")
			os.Exit(2)
		}
		msg, err := stageFrom(*from, *wal, *stageLock, otad.StageDirs{Rootfs: *rootfsDir, ESP: *espDir, Firmware: *firmwareDir}, *target, os.Stdout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "updated: stage-from: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(msg)
	default:
		fmt.Fprintln(os.Stderr, "usage: updated check|poll|serve|fetch-release|version|export-release|stage-from|stage-six|cancel-six|apply-live ...")
		os.Exit(2)
	}
}

func runSIX(cmd, manifest, revocation, wal, stageLock, bridgeDir string, dirs otad.StageDirs) (string, error) {
	lock, err := acquireStageLock(stageLock)
	if err != nil {
		return "", err
	}
	defer releaseStageLock(lock)
	if cmd == "cancel-six" {
		return otad.CancelSIX(wal, dirs, bridgeDir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	return otad.StageSIX(ctx, wal, manifest, revocation, rootPub, dirs, bridgeDir)
}

func stageFrom(from, wal, stageLock string, dirs otad.StageDirs, target bool, w io.Writer) (string, error) {
	lock, err := acquireStageLock(stageLock)
	if err != nil {
		return "", err
	}
	defer releaseStageLock(lock)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	last := -1
	ctx = otad.WithProgress(ctx, func(done, total int64) {
		if total <= 0 {
			return
		}
		if pct := int(done * 100 / total); pct != last {
			last = pct
			fmt.Fprintf(w, "progress %d\n", pct)
		}
	})
	return otad.StageFrom(ctx, wal, from, rootPub, dirs, target)
}

func releaseFeed(feed, feeds, arch string) (string, error) {
	if feed != "" {
		return feed, nil
	}
	for _, part := range strings.Split(feeds, ",") {
		name, url, ok := strings.Cut(part, "=")
		if ok && name == arch && url != "" {
			return url, nil
		}
	}
	return "", fmt.Errorf("no feed for %s: pass --feed or --feeds %s=URL", arch, arch)
}

func fetchRelease(feed, arch, out string, w io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	last := -1
	ctx = otad.WithProgress(ctx, func(done, total int64) {
		if total <= 0 {
			return
		}
		if pct := int(done * 100 / total); pct != last {
			last = pct
			fmt.Fprintf(w, "progress %d\n", pct)
		}
	})
	m, err := otad.FetchRelease(ctx, feed, arch, rootPub, out, func(i, n int, name string) {
		last = -1
		fmt.Fprintf(w, "file %d %d %s\n", i+1, n, name)
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "release %s %s\n", m.Version, arch)
	return nil
}

func fetchBytes(url string) ([]byte, error) {
	b, err := fetchOnce(url)
	var transient transientFeedError
	if errors.As(err, &transient) {
		otad.DropFeedConnections()
		return fetchOnce(url)
	}
	return b, err
}

func fetchOnce(url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := otad.FeedClient().Do(req)
	if err != nil {
		return nil, transientFeedError{err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("%s: status %d", url, resp.StatusCode)
		if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return nil, transientFeedError{err: err}
		}
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, transientFeedError{err: err}
	}
	return b, nil
}

// verifiedManifest fetches and verifies the feed's manifest against the embedded ROOT
// key (root -> signing-cert -> manifest). Returns the parsed manifest only if every
// signature checks out.
func verifiedManifest(feed string) (otad.Manifest, string, error) {
	feed = strings.TrimRight(feed, "/")
	get := func(name string) ([]byte, error) { return fetchBytes(feed + "/" + name) }

	certData, err := get("signing-cert.json")
	if err != nil {
		return otad.Manifest{}, "", err
	}
	certSig, err := get("signing-cert.json.sig")
	if err != nil {
		return otad.Manifest{}, "", err
	}
	signingPub, _, err := trust.VerifyCert(certData, certSig, rootPub, time.Now())
	if err != nil {
		return otad.Manifest{}, "", fmt.Errorf("signing cert: %w", err)
	}
	mData, err := get("manifest.json")
	if err != nil {
		return otad.Manifest{}, "", err
	}
	mSig, err := get("manifest.json.sig")
	if err != nil {
		return otad.Manifest{}, "", err
	}
	if !trust.Verify(mData, mSig, signingPub) {
		return otad.Manifest{}, "", fmt.Errorf("manifest signature invalid -- refusing")
	}
	m, err := otad.ParseManifest(mData)
	if err != nil {
		return otad.Manifest{}, "", err
	}
	return m, fmt.Sprintf("%x", sha256.Sum256(mData)), nil
}

func check(feed, current, wal string) Status {
	if current == "" {
		current = installedVersion(wal)
	}
	m, manifestSHA256, err := verifiedManifest(feed)
	if err != nil {
		var transient transientFeedError
		return Status{State: "error", Current: current, Error: err.Error(), retryable: errors.As(err, &transient)}
	}
	st := Status{
		Current: current, Latest: m.Version, State: "idle",
		ProductName: m.ProductName, ProductVersion: m.ProductVersion, ProductBuild: m.ProductBuild,
		manifestSHA256:  manifestSHA256,
		LoaderAvailable: m.LoaderVersion,
	}
	if newer(m.Version, current) {
		st.State = "available"
	}
	return st
}

// installedVersion reads the installed rootfs version from the deployment WAL if present,
// else falls back to os-release VERSION_ID, else "unknown". A staged candidate that is
// newer than current counts as installed, so the same release is not offered again
// while it is being stabilized.
func installedVersion(wal string) string {
	if wal == "" {
		wal = defaultWAL
	}
	if b, err := os.ReadFile(wal); err == nil {
		var d struct {
			RootFS struct {
				Current string `json:"current"`
				Pending string `json:"pending"`
			} `json:"rootfs"`
		}
		if json.Unmarshal(b, &d) == nil && d.RootFS.Current != "" {
			if d.RootFS.Pending != "" && newer(d.RootFS.Pending, d.RootFS.Current) {
				return d.RootFS.Pending
			}
			return d.RootFS.Current
		}
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(ln, "VERSION_ID="); ok {
				return strings.Trim(v, `"`)
			}
		}
	}
	return "unknown"
}

// newer reports whether version a is strictly newer than b, comparing the trailing
// integer (v2 > v1). If either lacks a numeric tail, falls back to string inequality.
func newer(a, b string) bool { return otad.Newer(a, b) }

type cfg struct {
	feed, sock, current, state string
	wal, rootfsDir, espDir     string
	firmwareDir                string
	stageLock                  string
	history                    string
	livePCR                    int
	channels                   channels
	policy, seen               string
	loaderAuto                 string
	autoDownloadOff            string
	neighbours                 neighbourPolicy
}

func requireFeed(c cfg) {
	if c.feedURL() != "" {
		return
	}
	fmt.Fprintln(os.Stderr, "updated: no update feed configured: pass --feed or --channels")
	os.Exit(2)
}

// pollOnce checks the feed without downloading or staging artifacts.
func pollOnce(c cfg) Status {
	if name, err := c.channels.adopt(installedOr(c.current, c.wal), latestVersion); err != nil {
		fmt.Fprintf(os.Stderr, "updated: channel: %v\n", err)
	} else if name != "" {
		fmt.Fprintf(os.Stderr, "updated: following the %s channel the running release came from\n", name)
	}
	return applyHold(check(c.feedURL(), c.current, c.wal), c.policy, c.seen, time.Now())
}

func installedOr(current, wal string) string {
	if current != "" {
		return current
	}
	return installedVersion(wal)
}

// writeState atomically writes the status file (temp + rename). Empty path is a no-op.
func writeState(path string, s Status) error {
	if path == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" {
		os.MkdirAll(dir, 0o755)
	}
	stored := struct {
		Status
		ManifestSHA256 string `json:"manifest_sha256,omitempty"`
	}{Status: s, ManifestSHA256: s.manifestSHA256}
	b, _ := json.MarshalIndent(stored, "", "  ")
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readState reads the status file. ok is false if it is absent or unparseable.
func readState(path string) (Status, bool) {
	if path == "" {
		return Status{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Status{}, false
	}
	stored := struct {
		Status
		ManifestSHA256 string `json:"manifest_sha256,omitempty"`
	}{}
	if json.Unmarshal(b, &stored) != nil {
		return Status{}, false
	}
	stored.Status.manifestSHA256 = stored.ManifestSHA256
	return stored.Status, true
}

var errStageBusy = errors.New("another update is already being staged")
var errNoStagedUpdate = errors.New("no staged update to reboot into")

func acquireStageLock(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("update staging lock path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create update lock directory: %w", err)
	}
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open update staging lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errStageBusy
		}
		return nil, fmt.Errorf("lock update staging: %w", err)
	}
	return lock, nil
}

func releaseStageLock(lock *os.File) {
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	_ = lock.Close()
}

// stage fetches + verifies + stages the candidate via otad.Stage while holding
// the lock shared with any other staging process.
func stage(parent context.Context, c cfg, expectedManifestSHA256 string, onProgress otad.ProgressFunc) (string, error) {
	lock, err := acquireStageLock(c.stageLock)
	if err != nil {
		return "", err
	}
	defer func() {
		releaseStageLock(lock)
	}()

	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	ctx = otad.WithProgress(ctx, onProgress)
	msg, err := otad.StageExpectedManifest(ctx, c.wal, strings.TrimRight(c.feedURL(), "/")+"/manifest.json", "", rootPub,
		otad.StageDirs{Rootfs: c.rootfsDir, ESP: c.espDir, Firmware: c.firmwareDir}, expectedManifestSHA256)
	if err != nil {
		_ = sealedlog.Emit(sealedlog.DefaultSocket, sealedlog.Record{Component: sealedlog.CompUpdated, Code: sealedlog.OtaDownloadFail})
	} else {
		_ = sealedlog.Emit(sealedlog.DefaultSocket, sealedlog.Record{Component: sealedlog.CompUpdated, Code: sealedlog.OtaStaged})
	}
	return msg, err
}

type statusStore struct {
	mu         sync.Mutex
	statePath  string
	live       Status
	advertised Status
	ctx        context.Context
	stop       context.CancelFunc
	stopped    chan struct{}
	watch      statusWatch
	declined   string
}

func (s *statusStore) currentLocked() Status {
	if s.live.State == "downloading" {
		return s.live
	}
	if status, ok := readState(s.statePath); ok {
		return status
	}
	return Status{State: "idle"}
}

func (s *statusStore) get() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentLocked()
}

func (s *statusStore) getForClient() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := s.currentLocked()
	s.advertiseLocked(status)
	return status
}

func (s *statusStore) advertise(status Status) Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advertiseLocked(status)
	return status
}

func (s *statusStore) advertiseLocked(status Status) {
	if status.State == "available" {
		s.advertised = status
		return
	}
	s.advertised = Status{}
}

func (s *statusStore) claimDownload(consentToken string) (Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := s.advertised
	if status.State != "available" || consentToken == "" || clientStatus(status).ConsentToken != consentToken {
		return s.currentLocked(), false
	}
	s.beginDownloadLocked(status)
	return status, true
}

func (s *statusStore) beginDownloadLocked(status Status) {
	s.advertised = Status{}
	s.ctx, s.stop = context.WithCancel(context.Background())
	s.stopped = make(chan struct{})
	s.live = status
	s.live.State = "downloading"
	s.live.Percent = 0
	s.live.Error = ""
	s.watch.notify()
}

func (s *statusStore) setProgress(done, total int64) {
	if total <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live.State == "downloading" {
		if percent := int(done * 100 / total); percent != s.live.Percent {
			s.live.Percent = percent
			s.watch.notify()
		}
	}
}

func (s *statusStore) complete(status Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = writeState(s.statePath, status)
	s.live = Status{}
	if s.stop != nil {
		s.stop()
		close(s.stopped)
	}
	s.ctx, s.stop, s.stopped = nil, nil, nil
	s.watch.notify()
}

func (s *statusStore) downloadContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

func (s *statusStore) abortDownload() {
	s.mu.Lock()
	stop, stopped := s.stop, s.stopped
	s.mu.Unlock()
	if stop == nil {
		return
	}
	stop()
	<-stopped
}

func (s *statusStore) publishPoll(status Status) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live.State == "downloading" {
		return s.live, nil
	}
	if current, ok := readState(s.statePath); ok && current.State == "ready" && !(status.State == "available" && newer(status.Latest, current.Latest)) {
		return current, nil
	}
	err := writeState(s.statePath, status)
	s.watch.notify()
	return status, err
}

func claimReboot(c cfg, statuses *statusStore) (*os.File, error) {
	lock, err := acquireStageLock(c.stageLock)
	if err != nil {
		return nil, err
	}
	if statuses.get().State != "ready" {
		releaseStageLock(lock)
		return nil, errNoStagedUpdate
	}
	_ = sealedlog.Emit(sealedlog.DefaultSocket, sealedlog.Record{Component: sealedlog.CompUpdated, Code: sealedlog.OtaReboot})
	return lock, nil
}

func listenSocket(path string) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("update socket path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to replace non-socket path %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, err
	}
	return ln, nil
}

// newUpdateServer serves status plus the download and reboot actions the UI drives.
// The first signed feed check starts only after serve has bound the socket.
func newUpdateServer(c cfg) *http.Server {
	statuses := statusStore{statePath: c.state}
	watchStateFile(c.state, statuses.watch.notify)
	download := func(s Status) {
		onProg := func(done, total int64) {
			statuses.setProgress(done, total)
		}
		done := s
		done.State = "ready"
		done.Percent = 100
		done.Error = ""
		ctx := statuses.downloadContext()
		if _, err := stage(ctx, c, s.manifestSHA256, onProg); err != nil {
			if ctx.Err() != nil {
				done = s
				done.State = "available"
				done.Percent = 0
			} else if errors.Is(err, errStageBusy) {
				done.State = "downloading"
				done.Percent = 0
			} else {
				done.State = "error"
				done.Percent = 0
				done.Error = err.Error()
			}
		}
		statuses.complete(done)
	}
	go watchAutoDownload(c, &statuses, download)

	writeJSON := func(w http.ResponseWriter, s Status) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(clientStatus(s))
	}
	requireMethod := func(w http.ResponseWriter, r *http.Request, method string) bool {
		if r.Method == method {
			return true
		}
		w.Header().Set("Allow", method)
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return false
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		st, ok := waitForStatus(r, &statuses.watch, func() Status {
			return liveOffer(c, statuses.getForClient())
		})
		if !ok {
			return
		}
		st.Tag = statusTag(st)
		writeJSON(w, st)
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		st, err := statuses.publishPoll(pollOnce(c))
		if err != nil {
			st.State = "error"
			st.Error = err.Error()
		}
		writeJSON(w, statuses.advertise(st))
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		query, queryErr := url.ParseQuery(r.URL.RawQuery)
		token := ""
		if values, ok := query["token"]; queryErr == nil && ok && len(query) == 1 && len(values) == 1 {
			token = values[0]
		}
		if st, ok := statuses.claimDownload(token); ok {
			go download(st)
			writeJSON(w, statuses.get())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(clientStatus(statuses.get()))
	})
	mux.HandleFunc("/download/cancel", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		current := statuses.get()
		if current.State != "downloading" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(clientStatus(current))
			return
		}
		statuses.decline(current.Latest)
		statuses.abortDownload()
		writeJSON(w, statuses.getForClient())
	})
	registerLoaderHandlers(mux, c, &statuses)
	registerAutoDownloadHandler(mux, c, &statuses)
	registerChannelHandlers(mux, c, &statuses)
	registerHistoryHandler(mux, c)
	registerFirmwareHandlers(mux, c)
	registerLiveHandlers(mux, c, &statuses)
	registerNeighbourHandlers(mux, c.neighbours)
	mux.HandleFunc("/reboot", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		lock, err := claimReboot(c, &statuses)
		if err != nil {
			message := errNoStagedUpdate.Error()
			if errors.Is(err, errStageBusy) {
				message = errStageBusy.Error()
			}
			http.Error(w, fmt.Sprintf(`{"error":%q}`, message), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		go func() {
			syscall.Sync()
			if err := syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART); err != nil {
				releaseStageLock(lock)
			}
		}()
	})
	go startupCheck(c, &statuses, 5*time.Second)
	if c.policy != "" {
		go releaseHeld(c, &statuses)
	}
	return &http.Server{Handler: mux}
}

// startupCheck retries initial signed checks while networking and the clock settle.
// Scheduled refreshes remain owned by updated-check.timer.
func startupCheck(c cfg, statuses *statusStore, retryDelay time.Duration) {
	const attempts = 8
	delay, maxDelay := retryDelay, 12*retryDelay
	for attempt := 0; attempt < attempts; attempt++ {
		checked := pollOnce(c)
		_, err := statuses.publishPoll(checked)
		if err != nil || checked.State != "error" || !checked.retryable {
			maybeAutoStageLoader(c, checked)
			maybeStageRecovery(c, checked)
			return
		}
		if attempt+1 < attempts {
			time.Sleep(delay)
			delay = min(2*delay, maxDelay)
		}
	}
}

// serve creates the unix socket before any network work, then starts the responder.
func serve(c cfg) error {
	ln, err := listenSocket(c.sock)
	if err != nil {
		return fmt.Errorf("listen %s: %w", c.sock, err)
	}
	defer ln.Close()
	if err := recordRunning(c.history, runningVersion(c.wal), osRelease("/etc/os-release", "BUILD_ID"), time.Now()); err != nil {
		fmt.Fprintf(os.Stderr, "updated: history %s: %v\n", c.history, err)
	}
	fmt.Fprintf(os.Stderr, "updated: serving %s (feed %s)\n", c.sock, c.feedURL())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startNeighbours(ctx, c, c.neighbours)
	return newUpdateServer(c).Serve(ln)
}
