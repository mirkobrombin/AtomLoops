package otad

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRootFSInPartsIsJoinedInOrder(t *testing.T) {
	parts := map[string][]byte{"/a": bytes.Repeat([]byte("a"), 70000), "/b": bytes.Repeat([]byte("b"), 30000), "/c": []byte("tail")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := parts[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "rootfs-next.erofs")
	m := Manifest{RootFSURL: srv.URL + "/a", RootFSParts: []string{srv.URL + "/a", srv.URL + "/b", srv.URL + "/c"}}
	if err := fetchRootFS(context.Background(), &verifiedManifest{}, m, dest, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append(append([]byte{}, parts["/a"]...), parts["/b"]...), parts["/c"]...)
	if !bytes.Equal(got, want) {
		t.Fatalf("joined %d bytes, want %d", len(got), len(want))
	}
	left, _ := filepath.Glob(dest + ".*")
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	m.RootFSParts = append(m.RootFSParts, srv.URL+"/missing")
	if err := fetchRootFS(context.Background(), &verifiedManifest{}, m, dest+"2", false); err == nil {
		t.Fatal("a missing part was accepted")
	}
	if _, err := os.Stat(dest + "2"); err == nil {
		t.Fatal("an incomplete image was left in place")
	}
}
