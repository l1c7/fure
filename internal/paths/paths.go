package paths

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	if os.Geteuid() == 0 {
		// Root state must never live in the invoking user's home or follow
		// user-controlled HOME/XDG_DATA_HOME: a manifest and backups owned
		// by an unprivileged user would let that user drive root deletes,
		// overwrites, chmod/chown and xattr changes through uninstall.
		// Use the root account's own home (normally /root).
		rootHome := "/root"
		if u, err := user.LookupId("0"); err == nil && u.HomeDir != "" {
			rootHome = u.HomeDir
		}
		return filepath.Join(rootHome, ".local", "share", "fure")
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

// ValidateRootStore rejects a root-mode store that an unprivileged user
// could tamper with. When euid is 0, the store directory (if it exists)
// must be root-owned mode 0700, and every existing ancestor up to "/"
// must be a root-owned, non-symlink directory that is not group/world
// writable — otherwise the invoking user could swap or plant manifests
// and backups that root later trusts.
func ValidateRootStore() error {
	if os.Geteuid() != 0 {
		return nil
	}
	return validateRootOwnedChain(DataDir(), true)
}

func validateRootOwnedChain(dir string, requirePrivate bool) error {
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("root fure store %q must be an absolute path", dir)
	}
	p := dir
	for {
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				if p == "/" {
					return fmt.Errorf("root fure store %s: no existing ancestor directory", dir)
				}
				p = filepath.Dir(p)
				continue
			}
			return fmt.Errorf("root fure store %s: %w", dir, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("root fure store %s: path component %s is a symlink", dir, p)
		}
		if !fi.IsDir() {
			return fmt.Errorf("root fure store %s: %s is not a directory", dir, p)
		}
		sys, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("root fure store %s: cannot determine owner of %s", dir, p)
		}
		if sys.Uid != 0 {
			return fmt.Errorf("root fure store %s: %s is owned by uid %d, not root", dir, p, sys.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("root fure store %s: %s is group/world writable (mode %04o)", dir, p, fi.Mode().Perm())
		}
		if requirePrivate && p == dir && fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("root fure store %s must not be accessible by group/others (mode %04o); chmod 0700 %s", dir, fi.Mode().Perm(), dir)
		}
		if p == "/" {
			return nil
		}
		p = filepath.Dir(p)
	}
}

func storeDirMode() os.FileMode {
	if os.Geteuid() == 0 {
		return 0o700
	}
	return 0o755
}

// EnsureDataDir creates (and re-validates) the fure data directory.
func EnsureDataDir() error {
	if err := ValidateRootStore(); err != nil {
		return err
	}
	if err := os.MkdirAll(DataDir(), storeDirMode()); err != nil {
		return err
	}
	return ValidateRootStore()
}

// EnsurePackageDir creates and validates the per-package directory,
// enforcing root-only permissions when running as root.
func EnsurePackageDir(name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	if err := EnsureDataDir(); err != nil {
		return "", err
	}
	dir := filepath.Join(DataDir(), "packages", name)
	if err := os.MkdirAll(dir, storeDirMode()); err != nil {
		return "", err
	}
	return dir, nil
}

func EnsureLayout() error {
	if err := EnsureDataDir(); err != nil {
		return err
	}
	return os.MkdirAll(PackagesDir(), storeDirMode())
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
