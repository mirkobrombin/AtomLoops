package otad

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultFirmwareMountPrefix is where the initramfs mounts each verified
// firmware bundle, followed by the bundle name.
const DefaultFirmwareMountPrefix = "/var/.fw-"

// FirmwareBundles lists the bundle subdirectories of the firmware slot dir,
// sorted. A missing slot dir means a base-only install and yields none.
func FirmwareBundles(firmwareDir string) ([]string, error) {
	entries, err := os.ReadDir(firmwareDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// MountedErofs returns the mount points that carry an erofs filesystem in a
// mounts table in the /proc/mounts format.
func MountedErofs(mountsPath string) (map[string]bool, error) {
	f, err := os.Open(mountsPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && fields[2] == "erofs" {
			out[fields[1]] = true
		}
	}
	return out, sc.Err()
}

// FirmwareProbeConfirm settles the trial of every firmware bundle from what
// actually mounted this boot: a bundle whose verified erofs is mounted at
// prefix+name is confirmed good, any other is rolled back. Every bundle is
// settled even when one fails; the failures are returned together.
func FirmwareProbeConfirm(walPath string, dirs StageDirs, mountsPath, prefix string) (string, error) {
	bundles, err := FirmwareBundles(dirs.Firmware)
	if err != nil {
		return "", err
	}
	if len(bundles) == 0 {
		return "no firmware bundles", nil
	}
	mounted, err := MountedErofs(mountsPath)
	if err != nil {
		return "", err
	}
	var lines, failures []string
	for _, b := range bundles {
		msg, err := FirmwareBootConfirm(walPath, dirs, b, mounted[filepath.Clean(prefix+b)])
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", b, err))
			continue
		}
		lines = append(lines, msg)
	}
	if len(failures) > 0 {
		return strings.Join(lines, "\n"), fmt.Errorf("firmware probe: %s", strings.Join(failures, "; "))
	}
	return strings.Join(lines, "\n"), nil
}
