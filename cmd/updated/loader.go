package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mirkobrombin/atomloops/internal/otad"
)

const defaultLoaderAuto = "/var/lib/updated/loader-auto"

type loaderStatus struct {
	otad.LoaderStatus
	Boot      otad.BootInfo `json:"boot"`
	Available int           `json:"available,omitempty"`
	Auto      bool          `json:"auto"`
	Message   string        `json:"message,omitempty"`
	Error     string        `json:"error,omitempty"`
}

func loaderAuto(flag string) bool {
	if flag == "" {
		return false
	}
	_, err := os.Stat(flag)
	return err == nil
}

func setLoaderAuto(flag string, on bool) error {
	if flag == "" {
		return errors.New("no --loader-auto file configured")
	}
	if !on {
		if err := os.Remove(flag); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(flag), 0o755); err != nil {
		return err
	}
	return os.WriteFile(flag, []byte("1\n"), 0o644)
}

func stageLoader(c cfg, retry bool) (string, error) {
	lock, err := acquireStageLock(c.stageLock)
	if err != nil {
		return "", err
	}
	defer releaseStageLock(lock)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	return otad.StageLoader(ctx, c.wal, strings.TrimRight(c.feedURL(), "/")+"/manifest.json", "", rootPub,
		otad.StageDirs{Rootfs: c.rootfsDir, ESP: c.espDir}, retry)
}

func maybeStageRecovery(c cfg, checked Status) {
	if checked.State != "idle" {
		return
	}
	lock, err := acquireStageLock(c.stageLock)
	if err != nil {
		return
	}
	defer releaseStageLock(lock)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	msg, err := otad.StageRecovery(ctx, c.wal, strings.TrimRight(c.feedURL(), "/")+"/manifest.json", "", rootPub,
		otad.StageDirs{Rootfs: c.rootfsDir, ESP: c.espDir})
	if err != nil {
		log.Printf("updated: %v", err)
	} else if msg != "" {
		log.Printf("updated: %s", msg)
	}
}

func maybeAutoStageLoader(c cfg, checked Status) {
	if !loaderAuto(c.loaderAuto) || checked.LoaderAvailable == 0 || checked.State != "idle" {
		return
	}
	st := otad.ReadLoaderStatus(otad.StageDirs{ESP: c.espDir})
	if st.Candidate != 0 || checked.LoaderAvailable <= st.Installed || checked.LoaderAvailable == st.Failed {
		return
	}
	stageLoader(c, false)
}

func registerLoaderHandlers(mux *http.ServeMux, c cfg, statuses *statusStore) {
	reply := func(w http.ResponseWriter, code int, st loaderStatus) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(st)
	}
	current := func() loaderStatus {
		return loaderStatus{
			LoaderStatus: otad.ReadLoaderStatus(otad.StageDirs{ESP: c.espDir}),
			Boot:         otad.ReadBootInfo(otad.StageDirs{ESP: c.espDir}),
			Available:    statuses.get().LoaderAvailable,
			Auto:         loaderAuto(c.loaderAuto),
		}
	}
	mux.HandleFunc("/loader", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		reply(w, http.StatusOK, current())
	})
	mux.HandleFunc("/loader/update", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		msg, err := stageLoader(c, r.URL.Query().Get("retry") == "1")
		st := current()
		if err != nil {
			st.Error = err.Error()
			reply(w, http.StatusConflict, st)
			return
		}
		st.Message = msg
		reply(w, http.StatusOK, st)
	})
	mux.HandleFunc("/loader/auto", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if err := setLoaderAuto(c.loaderAuto, r.URL.Query().Get("enable") == "1"); err != nil {
			st := current()
			st.Error = err.Error()
			reply(w, http.StatusInternalServerError, st)
			return
		}
		reply(w, http.StatusOK, current())
	})
}
