package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
)

const defaultAutoDownloadOff = "/var/lib/updated/auto-download-off"

type autoDownloadStatus struct {
	Auto  bool   `json:"auto"`
	Error string `json:"error,omitempty"`
}

// autoDownload reports whether updated downloads offered updates on its own.
// An empty path means the feature is not configured and stays off.
func autoDownload(off string) bool {
	if off == "" {
		return false
	}
	_, err := os.Stat(off)
	return os.IsNotExist(err)
}

func setAutoDownload(off string, on bool) error {
	if off == "" {
		return errors.New("no --auto-download-off file configured")
	}
	if on {
		if err := os.Remove(off); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(off), 0o755); err != nil {
		return err
	}
	return os.WriteFile(off, []byte("1\n"), 0o644)
}

// claimAutomatic starts a download of the offered update without a client
// consent token. A version whose download the user cancelled is left alone.
func (s *statusStore) claimAutomatic() (Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := s.currentLocked()
	if status.State != "available" || status.Latest == "" || status.Latest == s.declined {
		return status, false
	}
	s.beginDownloadLocked(status)
	return status, true
}

func (s *statusStore) decline(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.declined = version
}

func maybeAutoDownload(c cfg, statuses *statusStore, download func(Status)) bool {
	if !autoDownload(c.autoDownloadOff) || c.neighbours.meteredNow() {
		return false
	}
	st, ok := statuses.claimAutomatic()
	if !ok {
		return false
	}
	download(st)
	return true
}

// watchAutoDownload downloads every update that becomes available, whether
// the offer came from this process or from the timer driven `updated poll`.
func watchAutoDownload(c cfg, statuses *statusStore, download func(Status)) {
	if c.autoDownloadOff == "" {
		return
	}
	for {
		changed := statuses.watch.next()
		maybeAutoDownload(c, statuses, download)
		<-changed
	}
}

func registerAutoDownloadHandler(mux *http.ServeMux, c cfg, statuses *statusStore) {
	reply := func(w http.ResponseWriter, code int, st autoDownloadStatus) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(st)
	}
	mux.HandleFunc("/download/auto", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			reply(w, http.StatusOK, autoDownloadStatus{Auto: autoDownload(c.autoDownloadOff)})
		case http.MethodPost:
			on := r.URL.Query().Get("enable") == "1"
			if err := setAutoDownload(c.autoDownloadOff, on); err != nil {
				reply(w, http.StatusInternalServerError, autoDownloadStatus{Auto: autoDownload(c.autoDownloadOff), Error: err.Error()})
				return
			}
			if on {
				statuses.decline("")
				statuses.watch.notify()
			}
			reply(w, http.StatusOK, autoDownloadStatus{Auto: autoDownload(c.autoDownloadOff)})
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
	})
}
