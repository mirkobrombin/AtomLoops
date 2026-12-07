package defaults

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func setup(t *testing.T, cmdline string, files map[string]string) {
	t.Helper()
	root := t.TempDir()
	vendor := filepath.Join(root, "vendor")
	local := filepath.Join(root, "local")
	for _, dir := range []string{vendor, local} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	line := filepath.Join(root, "cmdline")
	if err := os.WriteFile(line, []byte(cmdline), 0o644); err != nil {
		t.Fatal(err)
	}
	oldDirs, oldLine := Directories, CommandLine
	Directories, CommandLine = []string{vendor, local}, line
	t.Cleanup(func() { Directories, CommandLine = oldDirs, oldLine })
}

func TestArgumentsFollowCommandArchAndOrder(t *testing.T) {
	setup(t, "quiet\n", map[string]string{
		"vendor/updated.args": "# feeds\ncheck,poll,serve@x86_64 --channels stable=https://x\ncheck,poll,serve@aarch64 --channels stable=https://a\nserve,apply-live --live-pcr 15\n",
		"local/updated.args":  "* --verbose\n",
	})
	got, err := For("updated", "serve", "aarch64")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--channels", "stable=https://a", "--live-pcr", "15", "--verbose"}
	if got.Skip || !reflect.DeepEqual(got.Arguments, want) {
		t.Fatalf("got %+v, want %v", got, want)
	}
	got, _ = For("updated", "version", "x86_64")
	if !reflect.DeepEqual(got.Arguments, []string{"--verbose"}) {
		t.Fatalf("version got %v", got.Arguments)
	}
}

func TestFileArgumentsReadTheFirstLine(t *testing.T) {
	setup(t, "", map[string]string{
		"manifest.url":        "https://six/manifest\nignored\n",
		"vendor/updated.args": "",
	})
	root := filepath.Dir(Directories[0])
	content := "stage-six --manifest @" + filepath.Join(root, "manifest.url") + " --revocation @" + filepath.Join(root, "missing") + "\n"
	if err := os.WriteFile(filepath.Join(Directories[0], "updated.args"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := For("updated", "stage-six", "x86_64")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--manifest", "https://six/manifest", "--revocation", ""}
	if !reflect.DeepEqual(got.Arguments, want) {
		t.Fatalf("got %v, want %v", got.Arguments, want)
	}
}

func TestSkipOnCommandLine(t *testing.T) {
	setup(t, "root=x sing.portable=1 quiet", map[string]string{
		"vendor/atomd.args": "skip-on-cmdline sing.portable=1 except status,version,--version,-v\n",
	})
	if got, _ := For("atomd", "run", "x86_64"); !got.Skip {
		t.Fatal("run must be skipped on a portable boot")
	}
	if got, _ := For("atomd", "status", "x86_64"); got.Skip {
		t.Fatal("status must still run")
	}
	setup(t, "root=x sing.portable=10", map[string]string{
		"vendor/atomd.args": "skip-on-cmdline sing.portable=1\n",
	})
	if got, _ := For("atomd", "run", "x86_64"); got.Skip {
		t.Fatal("a longer token must not match")
	}
}
