package paths

import (
	"os"
	"path/filepath"
	"strings"
)

func DataDir() string {
	if v := os.Getenv("FERRET_HOME"); v != "" {
		return v
	}
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "ferret")
}

func PackagesDir() string    { return filepath.Join(DataDir(), "packages") }
func PackageDir(name string) string { return filepath.Join(PackagesDir(), name) }
func IndexFile() string      { return filepath.Join(DataDir(), "index.json") }

func EnsureLayout() error {
	return os.MkdirAll(PackagesDir(), 0o755)
}

var blacklistPrefixes = []string{
	"/proc/", "/sys/", "/dev/", "/run/", "/tmp/", "/var/tmp/",
	"/var/lib/dpkg/", "/var/lib/rpm/", "/var/lib/apt/", "/var/cache/apt/",
	"/var/lib/pacman/", "/var/lib/portage/",
	"/var/log/",
}

// IsBlacklisted returns true for paths ferret should observe but never own:
// system package DBs, pseudo-filesystems, logs, and ferret's own store.
//
// FERRET_ALLOW_PREFIXES (colon-separated) grants exceptions — matched paths
// are tracked even if they'd otherwise hit the default blacklist. Useful for
// tests and for the rare case of tracking an install that writes under /tmp.
func IsBlacklisted(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return true
	}
	allow := os.Getenv("FERRET_ALLOW_PREFIXES")
	if allow != "" {
		for _, a := range strings.Split(allow, ":") {
			if a != "" && strings.HasPrefix(p, a) {
				return false
			}
		}
	}
	for _, pre := range blacklistPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	store := DataDir() + "/"
	if strings.HasPrefix(p, store) {
		return true
	}
	return false
}
