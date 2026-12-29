package pkgowner

import (
	"os/exec"
	"testing"
)

func TestLooksSystemOwned(t *testing.T) {
	yes := []string{
		"/usr/bin/ls", "/usr/local/bin/foo", "/lib/x86_64-linux-gnu/libssl.so",
		"/etc/foo.conf", "/opt/bar/bin/baz", "/var/lib/dpkg/status",
	}
	no := []string{
		"/home/u/.bashrc", "/tmp/foo", "/root/x", "/srv/w",
		"/var/log/syslog", // not /var/lib/
	}
	for _, p := range yes {
		if !LooksSystemOwned(p) {
			t.Errorf("want LooksSystemOwned(%q) = true", p)
		}
	}
	for _, p := range no {
		if LooksSystemOwned(p) {
			t.Errorf("want LooksSystemOwned(%q) = false", p)
		}
	}
}

// TestQuery_dpkg exercises the dpkg path end-to-end against the real
// system when dpkg is present. Skips otherwise so the test suite runs
// on rpm/pacman/busybox systems.
func TestQuery_dpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg not installed")
	}
	// /bin/ls is virtually guaranteed to be owned by coreutils on a
	// dpkg box; and a made-up path should not be.
	got := Query([]string{"/bin/ls", "/this/does/not/exist/zzz"})
	if v, ok := got["/bin/ls"]; !ok || v == "" {
		t.Errorf("expected /bin/ls to have an owner, got %q", v)
	}
	if _, ok := got["/this/does/not/exist/zzz"]; ok {
		t.Errorf("made-up path should not appear in map")
	}
}

func TestQuery_empty(t *testing.T) {
	if got := Query(nil); got != nil {
		t.Errorf("want nil map for nil input, got %v", got)
	}
}
