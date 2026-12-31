package paths

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// EffectiveHome resolves the home directory fure should treat as "the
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
	if v := os.Getenv("FURE_HOME"); v != "" {
		return v
	}
	home := EffectiveHome()
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "fure")
}

func PackagesDir() string { return filepath.Join(DataDir(), "packages") }
func IndexFile() string   { return filepath.Join(DataDir(), "index.json") }

// SandboxesDir is the parent of per-package persistent overlay dirs used
// by `fure install --sandbox` and `fure run`. Each sandbox is a self-
// contained tree under SandboxesDir()/<name>.
func SandboxesDir() string { return filepath.Join(DataDir(), "sandboxes") }

// PackageDir and SandboxDir compose a path under the fure store from a
// package/sandbox name. They apply the same validation as ValidName and
// PANIC on invalid input: an unvalidated name can let an attacker use
// "../foo" to make fure read or delete directories outside its store.
// Callers that accept names from the user should call ValidName first
// and surface a clean error; these functions are defense-in-depth.
func PackageDir(name string) string {
	if err := ValidName(name); err != nil {
		panic("paths.PackageDir: " + err.Error())
	}
	return filepath.Join(PackagesDir(), name)
}

func SandboxDir(name string) string {
	if err := ValidName(name); err != nil {
		panic("paths.SandboxDir: " + err.Error())
	}
	return filepath.Join(SandboxesDir(), name)
}

// ValidName enforces the one place that answers "is this a legal
// package or sandbox name?". A name is a single path segment that
// starts with an alphanumeric and is otherwise alphanumeric, dot,
// underscore, or hyphen. Explicitly rejects the empty string, path
// separators, "." and "..", leading dot/dash, and any non-ASCII.
//
// This matches what common installers actually use (bun, uv, nvm,
// oh-my-zsh, node-18.0.0, etc.) and refuses everything a
// directory-traversal attack needs.
func ValidName(name string) error {
	if name == "" {
		return errInvalidName("empty")
	}
	if name == "." || name == ".." {
		return errInvalidName("reserved")
	}
	if len(name) > 128 {
		return errInvalidName("too long (max 128 chars)")
	}
	c := name[0]
	if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return errInvalidName("must start with a letter or digit")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return errInvalidName("contains illegal character " + strconv.Quote(string(c)))
		}
	}
	return nil
}

type invalidNameError struct{ reason string }

func (e invalidNameError) Error() string {
	return "invalid name: " + e.reason + " — names must match [A-Za-z0-9][A-Za-z0-9._-]*"
}

func errInvalidName(reason string) error { return invalidNameError{reason} }

// IsInvalidName reports whether err came from ValidName.
func IsInvalidName(err error) bool {
	_, ok := err.(invalidNameError)
	return ok
}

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

// IsBlacklisted returns true for paths fure should observe but never own:
// system package DBs, pseudo-filesystems, logs, and fure's own store.
//
// FURE_ALLOW_PREFIXES (colon-separated) grants exceptions — matched paths
// are tracked even if they'd otherwise hit the default blacklist. Useful for
// tests and for the rare case of tracking an install that writes under /tmp.
func IsBlacklisted(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return true
	}
	allow := os.Getenv("FURE_ALLOW_PREFIXES")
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
