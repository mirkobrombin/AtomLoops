package main

import "testing"

func TestOptionsFailClosed(t *testing.T) {
	o, err := readOptions(nil)
	if err != nil || o.unlockProbe != "" || o.rescueShell != "/bin/sh" {
		t.Fatalf("defaults %+v %v", o, err)
	}
	o, err = readOptions([]string{"--unlock-probe", "/usr/bin/keyprobe", "--rescue-shell", "/usr/bin/rescue"})
	if err != nil || o.unlockProbe != "/usr/bin/keyprobe" || o.rescueShell != "/usr/bin/rescue" {
		t.Fatalf("parsed %+v %v", o, err)
	}
	if _, err := readOptions([]string{"--unknown"}); err == nil {
		t.Fatal("accepted an unknown option")
	}
}
