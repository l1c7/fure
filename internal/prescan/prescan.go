// Package prescan snapshots a short list of "likely-modified" config files
// under $HOME before the install runs, so the tracker has a trustworthy
// pre-image for those paths even when the in-flight snapshot would lose the
// race (openat O_RDWR + immediate rewrite-whole-file, etc.).
//
// Scope is deliberately small — shell rc + a handful of widely-used dotfiles.
// Extending the list is cheap (one line in defaultPaths); the cost is one
// stat and, for files that exist, one hash + one copy per entry at install
// start.
package prescan

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/l1c7/fure/internal/tracker"
	"github.com/l1c7/fure/internal/util"
)

// Entry records a pre-install reference for one path.
type Entry struct {
	Path     string
	Exists   bool
	SHA256   string
	Mode     string      // formatted "0%o", for display + manifest round-trip
	ModeBits os.FileMode // raw bits, for the tracer's PreMode synthesis
	IsDir    bool
	IsLink   bool
	UID      int
	GID      int
	// Xattrs: name → hex-encoded bytes. Captured so uninstall can undo
	// xattrs installers add on top of dotfiles (security.capability,
	// user.* tags, etc.).
	Xattrs map[string]string
	// Backup is the relative filename under the manifest's backup dir
	// where the pre-image bytes live. Empty if the file didn't exist or
	// was a directory / link / unreadable.
	Backup string
	// BackupUnreliable is set when a regular pre-existing file exists but
	// its pre-image copy was skipped (over the size cap) or failed. The
	// manifest propagates this so uninstall won't silently do a
	// metadata-only restore for changed content.
	BackupUnreliable bool
}

// defaultPaths lists the dotfiles pre-scanned by Run. Relative to $HOME.
// Keep the set tight: every entry costs a stat regardless, and a hash+copy
// when present. Shell rc files are the big win because installers love
// appending to them.
var defaultPaths = []string{
	// bash
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	// zsh
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
	// fish / nushell
	".config/fish/config.fish",
	".config/nushell/config.nu", ".config/nushell/env.nu",
	// misc widely-touched
	".inputrc",
	".gitconfig",
	".pam_environment",
	".xinitrc", ".xsession", ".xsessionrc",
}

// Run snapshots each path in home. For every file that exists, it also
// copies the content into backupDir with a sanitized filename so the
// uninstaller can restore it later without worrying about the tracer race.
//
// A path that doesn't exist still gets an Entry (Exists=false). Having the
// entry is what lets the tracker trust a later "file was created from
// scratch" classification rather than racing a stat.
func Run(home, backupDir string) (map[string]*Entry, error) {
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("prescan: resolve home: %w", err)
		}
		home = h
	}
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return nil, fmt.Errorf("prescan: backup dir: %w", err)
	}

	out := make(map[string]*Entry, len(defaultPaths))
	used := map[string]int{}
	maxBackup := maxBackupBytes()

	for _, rel := range defaultPaths {
		abs := filepath.Join(home, rel)
		e := &Entry{Path: abs}

		st, err := util.Stat(abs)
		if err != nil {
			out[abs] = e // Exists=false
			continue
		}
		e.Exists = true
		e.Mode = fmt.Sprintf("0%o", uint32(st.Mode))
		e.ModeBits = st.Mode
		e.IsDir = st.IsDir
		e.IsLink = st.IsLink
		e.UID = st.UID
		e.GID = st.GID
		e.Xattrs = st.Xattrs

		if !st.IsDir && !st.IsLink {
			captureRegular(e, abs, backupDir, used, maxBackup)
		} else if st.IsLink {
			// Writes through a symlinked dotfile land on the link target,
			// and the tracer now resolves to that target path. Seed a
			// trusted pre-image for the target too (Exists=false if the
			// link dangles) so append/write through the link gets the same
			// race-free baseline as a regular dotfile.
			target := util.ResolveSymlinks(abs, true)
			if target != "" && target != abs {
				if _, exists := out[target]; !exists {
					te := &Entry{Path: target}
					if tst, err := util.Stat(target); err == nil {
						te.Exists = true
						te.Mode = fmt.Sprintf("0%o", uint32(tst.Mode))
						te.ModeBits = tst.Mode
						te.IsDir = tst.IsDir
						te.IsLink = tst.IsLink
						te.UID = tst.UID
						te.GID = tst.GID
						te.Xattrs = tst.Xattrs
						if !tst.IsDir && !tst.IsLink {
							captureRegular(te, target, backupDir, used, maxBackup)
						}
					}
					out[target] = te
				}
			}
		}
		out[abs] = e
	}
	return out, nil
}

func captureRegular(e *Entry, path, backupDir string, used map[string]int, maxBackup int64) {
	if h, _ := util.SHA256File(path); h != "" {
		e.SHA256 = h
	}
	// Bound pre-image copies the same way the in-flight snapshotters do.
	// Always hash first so drift detection still works; if the copy is
	// skipped, flag the entry so uninstall won't pretend a metadata-only
	// restore recovered changed content.
	if maxBackup > 0 {
		if info, err := os.Stat(path); err != nil {
			e.BackupUnreliable = true
			return
		} else if info.Size() > maxBackup {
			e.BackupUnreliable = true
			return
		}
	}
	name := uniqueBackupName(path, used)
	dst := filepath.Join(backupDir, name)
	if err := tracker.CopyFile(path, dst); err == nil {
		e.Backup = name
	} else {
		e.BackupUnreliable = true
	}
}

// maxBackupBytes mirrors tracker.maxBackupBytes (kept local to avoid an
// import cycle). Defaults to 1 GiB; FURE_MAX_BACKUP_MB overrides, 0 means
// unlimited.
func maxBackupBytes() int64 {
	if v := os.Getenv("FURE_MAX_BACKUP_MB"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n * 1024 * 1024
		}
	}
	return 1024 * 1024 * 1024
}

// uniqueBackupName produces a filename for one path inside backupDir.
// Same scheme as the tracker's in-flight snapshotter so manifest readers
// don't need to know which code path produced the backup.
func uniqueBackupName(path string, used map[string]int) string {
	base := strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", "_")
	if base == "" {
		base = "root"
	}
	n := used[base]
	used[base] = n + 1
	if n == 0 {
		return base
	}
	return fmt.Sprintf("%s.%d", base, n)
}
