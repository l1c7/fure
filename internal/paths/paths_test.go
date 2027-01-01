package paths

import (
	"os"
	"path/filepath"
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

func TestValidateRootOwnedChainRejectsUnsafe(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("temp dir is root-owned when the test suite runs as root")
	}
	// Temp dirs are owned by the invoking non-root user, which is exactly
	// the store shape root mode must reject.
	dir := t.TempDir()
	if err := validateRootOwnedChain(dir, true); err == nil {
		t.Fatalf("validateRootOwnedChain(%q) accepted a non-root-owned store", dir)
	}
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := validateRootOwnedChain(linkDir, true); err == nil {
		t.Fatal("validateRootOwnedChain accepted a symlink store path")
	}
}

func TestRootDataDirIgnoresInvokerEnv(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires euid 0")
	}
	t.Setenv("FURE_HOME", "")
	t.Setenv("SUDO_USER", "nobody")
	t.Setenv("HOME", "/tmp/attacker-home")
	t.Setenv("XDG_DATA_HOME", "/tmp/attacker-xdg")
	got := filepath.Clean(DataDir())
	if strings.HasPrefix(got, "/tmp/attacker") {
		t.Fatalf("root DataDir followed invoking-user env: %s", got)
	}
	if strings.Contains(got, "attacker") {
		t.Fatalf("root DataDir unexpectedly contains attacker path: %s", got)
	}
}

func TestValidName(t *testing.T) {
	ok := []string{"foo", "bun", "node-18.0.0", "oh-my-zsh", "v0.6.0", "a", "a_b-c.d"}
	bad := []string{
		"",                 // empty
		".",                // reserved
		"..",               // reserved — would traverse
		"../victim",        // traversal
		"foo/bar",          // path separator
		"/absolute",        // path separator
		"foo\x00bar",       // null byte
		"-dash",            // leading dash
		".hidden",          // leading dot
		"foo bar",          // whitespace
		"foo;rm -rf /",     // shell metachars
		"日本",             // non-ASCII
		strings.Repeat("a", 129), // too long
	}
	for _, n := range ok {
		if err := ValidName(n); err != nil {
			t.Errorf("ValidName(%q) rejected: %v", n, err)
		}
	}
	for _, n := range bad {
		if err := ValidName(n); err == nil {
			t.Errorf("ValidName(%q) accepted — should have rejected", n)
		} else if !IsInvalidName(err) {
			t.Errorf("ValidName(%q) err not IsInvalidName: %v", n, err)
		}
	}
}

func TestPackageDirPanicsOnTraversal(t *testing.T) {
	t.Setenv("FURE_HOME", "/tmp/fure-x")
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("PackageDir(\"../victim\") did not panic; directory traversal still possible")
		}
	}()
	_ = PackageDir("../victim")
}

func TestSandboxDirPanicsOnTraversal(t *testing.T) {
	t.Setenv("FURE_HOME", "/tmp/fure-x")
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("SandboxDir(\"../victim\") did not panic")
		}
	}()
	_ = SandboxDir("../victim")
}
