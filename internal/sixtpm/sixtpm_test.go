package sixtpm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testHandle = 0x81010001

func startTPM(t *testing.T) string {
	t.Helper()
	for _, tool := range []string{"swtpm", "tpm2_pcrextend", "tpm2_unseal", "tpm2_createprimary", "tpm2_evictcontrol"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "tpm.sock")
	cmd := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock, "--ctrl", "type=unixio,path="+sock+".ctrl",
		"--flags", "startup-clear,not-need-init")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	Device = sock
	t.Setenv("TPM2TOOLS_TCTI", "swtpm:path="+sock)
	return sock
}

func openTPM(t *testing.T) *TPM {
	t.Helper()
	tpm, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	return tpm
}

func tool(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func extendLive(t *testing.T, pcr string, digest [32]byte) {
	t.Helper()
	if out, err := tool(t, "tpm2_pcrextend", pcr+":sha256="+hex.EncodeToString(digest[:])); err != nil {
		t.Fatalf("extend PCR %s: %v %s", pcr, err, out)
	}
}

func bootInto(t *testing.T, kernelcache [32]byte, events [][32]byte, others map[string][32]byte) {
	t.Helper()
	extendLive(t, "8", kernelcache)
	for _, e := range events {
		extendLive(t, "8", e)
	}
	for pcr, digest := range others {
		extendLive(t, pcr, digest)
	}
}

func unseal(t *testing.T) (string, error) {
	t.Helper()
	return tool(t, "tpm2_unseal", "-c", "0x81010001", "-p", "pcr:sha256:7,8,9,10,11")
}

func TestPolicyOpensOnlyOnThePredictedBoot(t *testing.T) {
	startTPM(t)
	kernelcache := sha256.Sum256([]byte("kernelcache"))
	manifest := sha256.Sum256([]byte("manifest"))
	chain := sha256.Sum256([]byte("chain"))
	launch := sha256.Sum256([]byte("launch"))
	var zero [32]byte
	policy := Policy{
		PCR8:  PCR8(kernelcache, nil),
		PCR9:  Extend(zero, manifest),
		PCR10: Extend(zero, chain),
		PCR11: Extend(zero, launch),
	}
	tpm := openTPM(t)
	object, err := tpm.Prepare(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := object.Persist(testHandle); err != nil {
		t.Fatal(err)
	}
	object.Release()
	name, present, err := tpm.Name(testHandle)
	if err != nil || !present || !bytes.Equal(name, object.Name) {
		t.Fatalf("persistent object: present %v, err %v", present, err)
	}
	tpm.Close()
	if out, err := unseal(t); err == nil {
		t.Fatalf("the secret opened before the boot was measured: %s", out)
	}
	bootInto(t, kernelcache, nil, map[string][32]byte{"9": manifest, "10": chain, "11": launch})
	out, err := unseal(t)
	if err != nil || out != Secret {
		t.Fatalf("the predicted boot did not open the secret: %v %q", err, out)
	}
	extendLive(t, "9", manifest)
	if out, err := unseal(t); err == nil {
		t.Fatalf("a different boot opened the secret: %s", out)
	}
}

func TestForeignObjectIsLeftAlone(t *testing.T) {
	dir := filepath.Dir(startTPM(t))
	ctx := filepath.Join(dir, "foreign.ctx")
	if out, err := tool(t, "tpm2_createprimary", "-C", "o", "-G", "ecc", "-c", ctx); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := tool(t, "tpm2_evictcontrol", "-C", "o", "-c", ctx, "0x81010001"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	exec.Command("tpm2_flushcontext", "-t").Run()
	tpm := openTPM(t)
	defer tpm.Close()
	before, _, err := tpm.Name(testHandle)
	if err != nil {
		t.Fatal(err)
	}
	object, err := tpm.Prepare(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer object.Release()
	if err := object.Persist(testHandle); err != ErrOccupied {
		t.Fatalf("persist over an existing object: %v", err)
	}
	if err := tpm.Remove(testHandle, object.Name); err != ErrForeignObject {
		t.Fatalf("remove a foreign object: %v", err)
	}
	if err := tpm.Remove(testHandle, nil); err != ErrForeignObject {
		t.Fatalf("remove without a recorded name: %v", err)
	}
	after, present, err := tpm.Name(testHandle)
	if err != nil || !present || !bytes.Equal(before, after) {
		t.Fatalf("the foreign object changed: present %v, err %v", present, err)
	}
}

func TestOwnObjectIsNeverReplacedAndIsRemovedByName(t *testing.T) {
	startTPM(t)
	tpm := openTPM(t)
	defer tpm.Close()
	first, err := tpm.Prepare(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Persist(testHandle); err != nil {
		t.Fatal(err)
	}
	first.Release()
	second, err := tpm.Prepare(Policy{PCR9: sha256.Sum256([]byte("next release"))})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Persist(testHandle); err != ErrOccupied {
		t.Fatalf("a second authorization replaced the first: %v", err)
	}
	second.Release()
	name, _, err := tpm.Name(testHandle)
	if err != nil || !bytes.Equal(name, first.Name) {
		t.Fatalf("the handle no longer holds the first object: %v", err)
	}
	if err := tpm.Remove(testHandle, first.Name); err != nil {
		t.Fatal(err)
	}
	if _, present, err := tpm.Name(testHandle); err != nil || present {
		t.Fatalf("the object is still there: present %v, err %v", present, err)
	}
	if err := tpm.Remove(testHandle, first.Name); err != nil {
		t.Fatalf("removing an absent object: %v", err)
	}
}

func TestPolicyDigestMatchesTheTPM(t *testing.T) {
	sock := startTPM(t)
	dir := filepath.Dir(sock)
	var p Policy
	p.PCR9 = sha256.Sum256([]byte("nine"))
	values := filepath.Join(dir, "values")
	var all []byte
	for _, v := range [][32]byte{p.PCR7, p.PCR8, p.PCR9, p.PCR10, p.PCR11} {
		all = append(all, v[:]...)
	}
	os.WriteFile(values, all, 0o600)
	session, digest := filepath.Join(dir, "trial.ctx"), filepath.Join(dir, "policy")
	if out, err := tool(t, "tpm2_startauthsession", "-S", session); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := tool(t, "tpm2_policypcr", "-S", session, "-l", "sha256:7,8,9,10,11", "-f", values, "-L", digest); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	want, err := os.ReadFile(digest)
	if err != nil {
		t.Fatal(err)
	}
	got := p.Digest()
	if !bytes.Equal(want, got[:]) {
		t.Fatalf("policy digest %x, the TPM computes %s", got, strings.TrimSpace(hex.EncodeToString(want)))
	}
}

func TestDeviceIsOpenedBlocking(t *testing.T) {
	old := Device
	Device = "/dev/ptmx"
	defer func() { Device = old }()
	tpm, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()
	f, ok := tpm.rw.(*os.File)
	if !ok {
		t.Fatalf("a character device opened as %T", tpm.rw)
	}
	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	var ferr error
	if err := raw.Control(func(fd uintptr) { flags, ferr = fcntlFlags(fd) }); err != nil || ferr != nil {
		t.Fatal(err, ferr)
	}
	if flags&syscall.O_NONBLOCK != 0 {
		t.Fatal("the TPM device is open without waiting: a read right after a command finds no response")
	}
}

func fcntlFlags(fd uintptr) (int, error) {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(flags), nil
}
