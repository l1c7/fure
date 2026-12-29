package paths

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// EffectiveHome resolves the home directory ferret should treat as "the
// user's". When running as root via sudo it returns SUDO_USER's home so
// state, prescan and install targets all land at a single consistent
// place regardless of whether the invoker passed `sudo -E` or plain sudo.
func EffectiveHome() string {
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
			if u, err := user.Lookup(sudoUser); err == nil {
				return u.HomeDir
			}
		}
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

func DataDir() string {
	if v := os.Getenv("FERRET_HOME"); v != "" {
		return v
	}
	home := EffectiveHome()
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "ferret")
}

func PackagesDir() string           { return filepath.Join(DataDir(), "packages") }
func PackageDir(name string) string { return filepath.Join(PackagesDir(), name) }
func IndexFile() string             { return filepath.Join(DataDir(), "index.json") }

func EnsureLayout() error {
	return os.MkdirAll(PackagesDir(), 0o755)
}

var blacklistPrefixes = []string{
	// pseudo-filesystems and transient state
	"/proc/", "/sys/", "/dev/", "/run/", "/var/run/",
	"/tmp/", "/var/tmp/",
	// system package databases
	"/var/lib/dpkg/", "/var/lib/rpm/", "/var/lib/apt/", "/var/cache/apt/",
	"/var/lib/pacman/", "/var/lib/portage/",
	// system logs + session accounting (utmp/wtmp/btmp get written by
	// sudo, login, cron and friends — never anything we "own")
	"/var/log/",
	// sudo's own state
	"/var/lib/sudo/", "/var/db/sudo/",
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
