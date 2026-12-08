package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mirkobrombin/atomloops/internal/deployment"
)

type autoServer struct {
	t       *testing.T
	handler http.Handler
	cfg     cfg
}

func newAutoServer(t *testing.T, feed string, configure func(*cfg)) autoServer {
	t.Helper()
	work := t.TempDir()
	wal := filepath.Join(work, "deployment.json")
	if err := deployment.New("dev", "v1").Save(wal); err != nil {
		t.Fatal(err)
	}
	c := cfg{
		feed: feed, current: "v1", state: filepath.Join(work, "status.json"), wal: wal,
		rootfsDir: filepath.Join(work, "rootfs"), espDir: filepath.Join(work, "esp"),
		firmwareDir: filepath.Join(work, "firmware"), stageLock: filepath.Join(work, "stage.lock"),
		autoDownloadOff: filepath.Join(work, "auto-download-off"),
	}
	c.neighbours.metered = filepath.Join(work, "metered")
	if configure != nil {
		configure(&c)
	}
	return autoServer{t: t, handler: newUpdateServer(c).Handler, cfg: c}
}

func (s autoServer) request(method, path string, out any) int {
	s.t.Helper()
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			s.t.Fatalf("%s %s: %s", method, path, rec.Body.String())
		}
	}
	return rec.Code
}

func (s autoServer) status() Status {
	s.t.Helper()
	var st Status
	s.request(http.MethodGet, "/status", &st)
	return st
}

func (s autoServer) waitState(want string) Status {
	s.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := s.status()
		if st.State == want {
			return st
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("status = %+v, want %s", st, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s autoServer) holdState(want string, d time.Duration) {
	s.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if st := s.status(); st.State != want {
			s.t.Fatalf("status = %+v, want it to stay %s", st, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func useFeed(t *testing.T) (string, *feedStats) {
	t.Helper()
	feed, rp, stats, _ := setupFeed(t)
	old := rootPub
	rootPub = rp
	t.Cleanup(func() { rootPub = old })
	return feed, stats
}

func TestOfferedUpdateDownloadsWithoutTheSession(t *testing.T) {
	feed, _ := useFeed(t)
	s := newAutoServer(t, feed, nil)
	s.request(http.MethodGet, "/check", nil)
	if st := s.waitState("ready"); st.Latest != "v2" {
		t.Fatalf("ready status = %+v, want v2", st)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.rootfsDir, "rootfs-next.erofs")); err != nil {
		t.Fatalf("automatic download staged nothing: %v", err)
	}
}

func TestAutomaticDownloadWaitsWhenTurnedOff(t *testing.T) {
	feed, stats := useFeed(t)
	s := newAutoServer(t, feed, func(c *cfg) {
		if err := os.WriteFile(c.autoDownloadOff, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	s.request(http.MethodGet, "/check", nil)
	s.waitState("available")
	s.holdState("available", 200*time.Millisecond)
	if got := stats.artifacts.Load(); got != 0 {
		t.Fatalf("downloaded %d artifacts while automatic downloads are off", got)
	}
}

func TestAutomaticDownloadWaitsOnAMeteredNetwork(t *testing.T) {
	feed, stats := useFeed(t)
	s := newAutoServer(t, feed, func(c *cfg) {
		if err := os.WriteFile(c.neighbours.metered, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	})
	s.request(http.MethodGet, "/check", nil)
	s.waitState("available")
	s.holdState("available", 200*time.Millisecond)
	if got := stats.artifacts.Load(); got != 0 {
		t.Fatalf("downloaded %d artifacts on a metered network", got)
	}
	if err := os.Remove(s.cfg.neighbours.metered); err != nil {
		t.Fatal(err)
	}
	s.request(http.MethodGet, "/check", nil)
	s.waitState("ready")
}

func TestCancelledUpdateIsNotDownloadedAgainOnItsOwn(t *testing.T) {
	feed, stats := useFeed(t)
	stats.stall.Store(true)
	s := newAutoServer(t, feed, nil)
	s.request(http.MethodGet, "/check", nil)
	s.waitState("downloading")
	for stats.artifacts.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	var cancelled Status
	if code := s.request(http.MethodPost, "/download/cancel", &cancelled); code != http.StatusOK || cancelled.State != "available" {
		t.Fatalf("cancel = %d %+v, want the offer back", code, cancelled)
	}
	s.request(http.MethodGet, "/check", nil)
	s.holdState("available", 200*time.Millisecond)
}

func TestAutomaticDownloadSwitch(t *testing.T) {
	feed, stats := useFeed(t)
	s := newAutoServer(t, feed, nil)
	var auto autoDownloadStatus
	if code := s.request(http.MethodGet, "/download/auto", &auto); code != http.StatusOK || !auto.Auto {
		t.Fatalf("default = %d %+v, want on", code, auto)
	}
	if code := s.request(http.MethodPost, "/download/auto?enable=0", &auto); code != http.StatusOK || auto.Auto {
		t.Fatalf("turn off = %d %+v", code, auto)
	}
	if _, err := os.Stat(s.cfg.autoDownloadOff); err != nil {
		t.Fatalf("turning off left no marker: %v", err)
	}
	s.request(http.MethodGet, "/check", nil)
	s.waitState("available")
	s.holdState("available", 200*time.Millisecond)
	if got := stats.artifacts.Load(); got != 0 {
		t.Fatalf("downloaded %d artifacts while off", got)
	}
	if code := s.request(http.MethodPost, "/download/auto?enable=1", &auto); code != http.StatusOK || !auto.Auto {
		t.Fatalf("turn on = %d %+v", code, auto)
	}
	s.waitState("ready")
}

func TestAutomaticDownloadNeedsAConfiguredSwitch(t *testing.T) {
	if autoDownload("") {
		t.Fatal("an unconfigured switch must keep automatic downloads off")
	}
	if err := setAutoDownload("", true); err == nil {
		t.Fatal("setting an unconfigured switch must fail")
	}
}
