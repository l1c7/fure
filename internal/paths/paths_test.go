package paths

import (
	"strings"
	"testing"
)

func TestBlacklistedSystemPaths(t *testing.T) {
	cases := map[string]bool{
		"/proc/cpuinfo":               true,
		"/sys/devices/x":              true,
		"/dev/null":                   true,
		"/tmp/foo":                    true,
		"/var/tmp/x":                  true,
		"/var/lib/dpkg/status":        true,
		"/var/cache/apt/pkgcache.bin": true,
		"/var/log/syslog":             true,
		"/var/run/utmp":               true,
		"/var/run/some.pid":           true,
		"/var/lib/sudo/ts/user":       true,
		"/var/db/sudo/ts/user":        true,
		"/home/user/.bashrc":          false,
		"/usr/local/bin/tool":         false,
		"/opt/foo":                    false,
		"relative/path":               true, // non-absolute: refuse
	}
	for p, want := range cases {
		if got := IsBlacklisted(p); got != want {
			t.Errorf("IsBlacklisted(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestOwnDataDirBlacklisted(t *testing.T) {
	t.Setenv("FURE_HOME", "/opt/fure-test")
	if !IsBlacklisted("/opt/fure-test/packages/foo/manifest.json") {
		t.Fatal("fure's own store should be blacklisted")
	}
	if IsBlacklisted("/opt/fure-test-other/x") {
		t.Fatal("prefix should be anchored at the slash boundary")
	}
}

func TestLayoutPaths(t *testing.T) {
	t.Setenv("FURE_HOME", "/tmp/fure-x")
	if !strings.HasPrefix(PackagesDir(), "/tmp/fure-x") {
		t.Fatalf("PackagesDir: %s", PackagesDir())
	}
	if PackageDir("foo") != "/tmp/fure-x/packages/foo" {
		t.Fatalf("PackageDir: %s", PackageDir("foo"))
	}
	if IndexFile() != "/tmp/fure-x/index.json" {
		t.Fatalf("IndexFile: %s", IndexFile())
	}
}
