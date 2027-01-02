// Package uninstaller reverses a tracked install: delete CREATED files,
// optionally restore MODIFIED/DELETED ones, refuse on drift unless forced.
package uninstaller

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/util"
)

type Options struct {
	Name             string
	RestoreModified  bool
	Force            bool // ignore drift, proceed anyway
	DryRun           bool
	NoServiceCleanup bool // skip the systemctl stop/disable + udev/cron reloads
	JSON             bool // emit one-line JSON summary in place of chatty output
	Stdout           io.Writer
	Stderr           io.Writer
}

type Report struct {
	DeletedFiles    []string
	PrunedDirs      []string
	DirsKept        []string // created by install, left behind because non-empty
	Restored        []string
	SkippedModified []string
	SkippedShared   []string          // another fure package also owns this path
	SkippedPM       map[string]string // path -> "dpkg:<pkg>" — owned by a native PM
	Drift           []string
	Missing         []string
	Errors          []string
	// StatePreserved is true when errors kept the package dir / backups /
	// index entry in place for a retry, instead of deleting them.
	StatePreserved bool
}

func Uninstall(opts Options) (*Report, error) {
	if opts.Name == "" {
		return nil, errors.New("uninstall: name is required")
	}
	m, err := manifest.Load(opts.Name)
	if err != nil {
		return nil, fmt.Errorf("load manifest: %w", err)
	}

	rep := &Report{SkippedPM: map[string]string{}}

	// Privilege gate: if any CREATED file or dir is owned by a user other
	// than the one running fure, we won't be able to delete it. Fail
	// fast with a clear message instead of spraying EPERM errors.
	if os.Geteuid() != 0 {
		if owner, path := firstForeignOwnedPath(m); owner != "" {
			fmt.Fprintf(opts.Stderr,
				"fure: this package has files owned by uid %s (e.g. %s);\n"+
					"  re-run as: sudo fure uninstall %s\n",
				owner, path, opts.Name)
			return nil, fmt.Errorf("privilege mismatch (need to run as root)")
		}
	}

	// Drift pass first. A file is "drifted" if its current content differs
	// from the recorded SHA for CREATED or from PostSHA256 for MODIFIED.
	// Missing files are noted separately (not drift). Fail closed: only a
	// successfully computed matching hash proves a file is unchanged. A
	// type change, unreadable file, or non-regular file (SHA256File returns
	// ("", nil)) is treated as unverifiable drift, not as "unchanged".
	for _, f := range m.Files {
		if f.IsDir {
			continue
		}
		var expected string
		switch f.Op {
		case manifest.Created:
			expected = f.SHA256
		case manifest.Modified:
			expected = f.PostSHA256
		}
		if expected == "" {
			continue
		}
		st, statErr := os.Lstat(f.Path)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				if f.Op == manifest.Created {
					rep.Missing = append(rep.Missing, f.Path)
				}
				continue
			}
			// Cannot even stat the path: unknown state must not be treated
			// as verified unchanged.
			rep.Drift = append(rep.Drift, f.Path)
			continue
		}
		isRegular := st.Mode().IsRegular()
		isLink := st.Mode()&os.ModeSymlink != 0
		if !isRegular && !isLink {
			// File type changed (directory, FIFO, socket, device, ...).
			rep.Drift = append(rep.Drift, f.Path)
			continue
		}
		cur, hashErr := util.SHA256File(f.Path)
		if hashErr != nil || cur == "" {
			// Hashing failed or the file disappeared/raced to a special
			// file between Lstat and open. Refuse to assume unchanged.
			rep.Drift = append(rep.Drift, f.Path)
			continue
		}
		if cur != expected {
			// Soften drift for the append-and-user-added-more case: if we
			// have a line-level diff for this file and the current tail
			// still ends with our appended lines, the user's change is
			// above our additions. We can revert cleanly without losing
			// user edits, so don't treat this as drift.
			if isRegular && f.Op == manifest.Modified && len(f.AddedLines) > 0 && currentContainsAddedLines(f.Path, f.AddedLines) {
				continue
			}
			rep.Drift = append(rep.Drift, f.Path)
		}
	}

	if len(rep.Drift) > 0 && !opts.Force {
		fmt.Fprintf(opts.Stderr, "fure: refusing to uninstall — %d file(s) changed since install:\n", len(rep.Drift))
		for _, p := range rep.Drift {
			fmt.Fprintf(opts.Stderr, "  drift: %s\n", p)
		}
		fmt.Fprintln(opts.Stderr, "re-run with --force to proceed anyway")
		return rep, errors.New("drift detected")
	}

	// Build a set of paths owned by *other* packages so shared files are
	// kept in place instead of being deleted out from under another install.
	// An incomplete ownership scan is a hard error: treating "could not
	// load some manifests" as "nobody else owns this file" would delete
	// shared files out from under another package.
	otherOwners, err := otherPackageOwners(opts.Name)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("shared-file ownership check: %v", err))
		return rep, fmt.Errorf("shared-file ownership check: %w", err)
	}
	if err := paths.ValidateRootStore(); err != nil {
		return rep, err
	}

	// Pre-pass: classify any files-about-to-be-removed that belong to a
	// running system service manager (systemd units, cron drops, udev
	// rules). We stop + disable units *before* deleting their files so we
	// don't leave orphaned processes and dangling wants/ symlinks; we
	// batch udev/cron reloads to run after all deletions.
	svcPlan := planServiceCleanup(m)
	if !opts.NoServiceCleanup && !opts.DryRun && os.Geteuid() == 0 {
		for _, unit := range svcPlan.units {
			if err := systemctl("stop", unit); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("systemctl stop %s: %v", unit, err))
			}
			if err := systemctl("disable", unit); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("systemctl disable %s: %v", unit, err))
			}
		}
	}

	// Process files deepest-first so parent dirs become empty before we rmdir.
	var createdDirs []string
	files := make([]manifest.File, len(m.Files))
	copy(files, m.Files)
	sort.Slice(files, func(i, j int) bool {
		return len(files[i].Path) > len(files[j].Path)
	})

	for _, f := range files {
		switch f.Op {
		case manifest.Created:
			if f.IsDir {
				createdDirs = append(createdDirs, f.Path)
				continue
			}
			if owners := otherOwners[f.Path]; len(owners) > 0 {
				rep.SkippedShared = append(rep.SkippedShared, fmt.Sprintf("%s (also owned by %s)", f.Path, strings.Join(owners, ", ")))
				continue
			}
			if f.ExternalOwner != "" {
				// A native package manager owns this file. Deleting it
				// would strand whatever else depends on that package.
				rep.SkippedPM[f.Path] = f.ExternalOwner
				continue
			}
			if opts.DryRun {
				rep.DeletedFiles = append(rep.DeletedFiles, f.Path)
				continue
			}
			if err := removeFile(f.Path); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("remove %s: %v", f.Path, err))
			} else {
				rep.DeletedFiles = append(rep.DeletedFiles, f.Path)
			}
		case manifest.Modified:
			if !opts.RestoreModified {
				rep.SkippedModified = append(rep.SkippedModified, f.Path)
				continue
			}
			// Line-level revert first: it removes the exact lines the
			// install appended without needing the whole-file backup.
			// It is therefore still usable after `fure clean` pruned the
			// backup (which marks BackupUnreliable to block the
			// metadata-only and whole-file fallbacks below).
			if len(f.AddedLines) > 0 {
				if opts.DryRun {
					rep.Restored = append(rep.Restored, f.Path)
					continue
				}
				if ok, err := removeAppendedLines(f.Path, f.AddedLines); err == nil && ok {
					// Mode/owner/xattrs still need to roll back — the install
					// may have both appended AND chmod'd.
					if restoreMetadata(f, &rep.Errors) {
						rep.Restored = append(rep.Restored, f.Path)
					}
					continue
				}
				// Line-level revert didn't apply (user reformatted the
				// block). If we have a reliable whole-file backup we'll
				// try that next; otherwise there is nothing more we can
				// do, so report it and move on.
				if f.BackupUnreliable {
					rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: backup is unreliable or unavailable (pre-image lost, oversized, or unreadable)", f.Path))
					rep.SkippedModified = append(rep.SkippedModified, f.Path)
					continue
				}
				if f.Backup == "" {
					rep.SkippedModified = append(rep.SkippedModified, f.Path)
					fmt.Fprintf(opts.Stderr, "fure: %s: AddedLines block didn't match current content; leaving file untouched\n", f.Path)
					continue
				}
			}
			if f.BackupUnreliable {
				rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: backup is unreliable or unavailable (pre-image lost, oversized, or unreadable)", f.Path))
				rep.SkippedModified = append(rep.SkippedModified, f.Path)
				continue
			}
			// Metadata-only change: no file backup, but we have mode/owner/
			// xattrs to restore.
			if f.Backup == "" && (f.PreMode != "" || f.PreUID != 0 || f.PreGID != 0 || len(f.PreXattrs) > 0) {
				if opts.DryRun {
					rep.Restored = append(rep.Restored, f.Path)
					continue
				}
				if restoreMetadata(f, &rep.Errors) {
					rep.Restored = append(rep.Restored, f.Path)
				}
				continue
			}
			if f.Backup == "" {
				rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: no backup recorded", f.Path))
				continue
			}
			if opts.DryRun {
				rep.Restored = append(rep.Restored, f.Path)
				continue
			}
			src, err := safeBackupPath(opts.Name, f.Backup)
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: %v", f.Path, err))
				continue
			}
			if err := copyFileSafe(src, f.Path, false); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: %v", f.Path, err))
			} else {
				if restoreMetadata(f, &rep.Errors) {
					rep.Restored = append(rep.Restored, f.Path)
				}
			}
		case manifest.Deleted:
			if !opts.RestoreModified {
				continue
			}
			if f.BackupUnreliable {
				rep.Errors = append(rep.Errors, fmt.Sprintf("resurrect %s: backup is unreliable or unavailable", f.Path))
				continue
			}
			if f.Backup == "" {
				rep.Errors = append(rep.Errors, fmt.Sprintf("resurrect %s: no backup", f.Path))
				continue
			}
			if opts.DryRun {
				rep.Restored = append(rep.Restored, f.Path)
				continue
			}
			src, err := safeBackupPath(opts.Name, f.Backup)
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("resurrect %s: %v", f.Path, err))
				continue
			}
			if err := copyFileSafe(src, f.Path, true); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("resurrect %s: %v", f.Path, err))
			} else {
				if restoreMetadata(f, &rep.Errors) {
					rep.Restored = append(rep.Restored, f.Path)
				}
			}
		}
	}

	// Prune created dirs bottom-up, only if empty and not shared.
	sort.Slice(createdDirs, func(i, j int) bool {
		return len(createdDirs[i]) > len(createdDirs[j])
	})
	for _, d := range createdDirs {
		if owners := otherOwners[d]; len(owners) > 0 {
			rep.SkippedShared = append(rep.SkippedShared, fmt.Sprintf("%s (dir, also owned by %s)", d, strings.Join(owners, ", ")))
			continue
		}
		if opts.DryRun {
			// In dry-run we optimistically count as prunable; may be inaccurate
			// if other files prevent removal at real run time.
			rep.PrunedDirs = append(rep.PrunedDirs, d)
			continue
		}
		if err := removeDir(d); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) ||
				strings.Contains(err.Error(), "not empty") || strings.Contains(err.Error(), "directory not empty") {
				rep.DirsKept = append(rep.DirsKept, d)
				continue
			}
			rep.Errors = append(rep.Errors, fmt.Sprintf("rmdir %s: %v", d, err))
		} else {
			rep.PrunedDirs = append(rep.PrunedDirs, d)
		}
	}

	// Post-deletion reloads. Units are already stopped above; this tells
	// systemd/udev/cron that the files are gone so they don't keep stale
	// state. Harmless if the respective daemon isn't installed.
	if !opts.NoServiceCleanup && !opts.DryRun && os.Geteuid() == 0 {
		if svcPlan.systemdReload {
			_ = systemctl("daemon-reload")
			_ = systemctl("reset-failed")
		}
		if svcPlan.udevReload {
			_ = runCmd("udevadm", "control", "--reload")
			_ = runCmd("udevadm", "trigger")
		}
		if svcPlan.cronReload {
			// cron re-reads /etc/cron.d on SIGHUP, which systemctl triggers.
			_ = systemctl("reload", "cron")
		}
	}

	if !opts.DryRun {
		// If anything errored during the uninstall — a file couldn't
		// be deleted, a restore failed, a shared-package check blew
		// up — keep the package dir, backups, manifest, and index
		// entry. Those are the only artifacts the user has to retry
		// with after fixing the root cause. Nuking them on a partial
		// failure turns a recoverable situation into "orphan files on
		// disk, no record of what they were, no way to undo." Noisy
		// warning so the user knows state is intentionally preserved.
		//
		// Soft skips (systemd units not stopped, directories not
		// pruned because they still hold other files) DO count: they
		// often mean the user has leftover state worth inspecting
		// before dropping the manifest. If they really want to drop
		// state anyway, re-running after confirming the leftover
		// files are gone will succeed cleanly.
		if len(rep.Errors) > 0 {
			fmt.Fprintf(opts.Stderr,
				"fure: %d error(s) during uninstall; package %q preserved so you can retry.\n",
				len(rep.Errors), opts.Name)
			fmt.Fprintf(opts.Stderr,
				"      state at: %s\n", paths.PackageDir(opts.Name))
			fmt.Fprintf(opts.Stderr,
				"      to delete state anyway after confirming cleanup: rm -rf %s && fure gc\n",
				paths.PackageDir(opts.Name))
			rep.StatePreserved = true
		} else {
			if err := os.RemoveAll(paths.PackageDir(opts.Name)); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("remove package dir: %v", err))
				rep.StatePreserved = true
			} else {
				_ = manifest.WithIndexLock(func(idx *manifest.Index) error {
					idx.Remove(opts.Name)
					return nil
				})
				_ = manifest.AppendJournal(manifest.JournalEntry{
					Time: time.Now().UTC(), Action: "uninstall", Package: opts.Name,
					Files: len(rep.DeletedFiles),
				})
			}
		}
	}

	if len(svcPlan.units) > 0 {
		action := "stopped + disabled"
		if opts.NoServiceCleanup {
			action = "left running (--no-service-cleanup)"
		} else if os.Geteuid() != 0 {
			action = "left running (not root)"
		} else if opts.DryRun {
			action = "would stop + disable"
		}
		fmt.Fprintf(opts.Stdout, "fure: %d systemd unit(s) %s: %s\n",
			len(svcPlan.units), action, strings.Join(svcPlan.units, " "))
	}

	verb := "uninstalled"
	if opts.DryRun {
		verb = "would uninstall"
	}
	if opts.JSON {
		b, _ := json.Marshal(map[string]any{
			"event":               "uninstall",
			"name":                opts.Name,
			"dry_run":             opts.DryRun,
			"deleted_files":       len(rep.DeletedFiles),
			"pruned_dirs":         len(rep.PrunedDirs),
			"dirs_kept":           len(rep.DirsKept),
			"skipped_shared":      len(rep.SkippedShared),
			"skipped_pm":          rep.SkippedPM,
			"skipped_modified":    len(rep.SkippedModified),
			"restored":            len(rep.Restored),
			"errors":              rep.Errors,
			"tracking_incomplete": m.TrackingIncomplete,
		})
		fmt.Fprintln(opts.Stdout, string(b))
		return rep, nil
	}
	fmt.Fprintf(opts.Stdout,
		"fure: %s %q — %d files deleted, %d dirs pruned, %d dirs kept (non-empty), %d shared skipped, %d modified skipped, %d restored, %d errors\n",
		verb, opts.Name,
		len(rep.DeletedFiles), len(rep.PrunedDirs), len(rep.DirsKept),
		len(rep.SkippedShared), len(rep.SkippedModified), len(rep.Restored), len(rep.Errors),
	)
	if len(rep.SkippedShared) > 0 {
		fmt.Fprintln(opts.Stdout, "shared paths left in place:")
		for _, s := range rep.SkippedShared {
			fmt.Fprintf(opts.Stdout, "  %s\n", s)
		}
	}
	if len(rep.SkippedPM) > 0 {
		// Group by owner: "dpkg:libssl-dev" → files
		byPkg := map[string][]string{}
		for p, owner := range rep.SkippedPM {
			byPkg[owner] = append(byPkg[owner], p)
		}
		var owners []string
		for o := range byPkg {
			owners = append(owners, o)
		}
		sort.Strings(owners)
		fmt.Fprintf(opts.Stdout, "\nkept (%d file(s) owned by a native package manager — deleting would break the host):\n", len(rep.SkippedPM))
		for _, o := range owners {
			fmt.Fprintf(opts.Stdout, "  %s:\n", o)
			sort.Strings(byPkg[o])
			for _, p := range byPkg[o] {
				fmt.Fprintf(opts.Stdout, "    %s\n", p)
			}
			// Suggest the right removal command.
			switch {
			case strings.HasPrefix(o, "dpkg:"):
				fmt.Fprintf(opts.Stdout, "    to remove: sudo apt remove %s\n", strings.TrimPrefix(o, "dpkg:"))
			case strings.HasPrefix(o, "rpm:"):
				fmt.Fprintf(opts.Stdout, "    to remove: sudo dnf remove %s\n", strings.TrimPrefix(o, "rpm:"))
			case strings.HasPrefix(o, "pacman:"):
				fmt.Fprintf(opts.Stdout, "    to remove: sudo pacman -R %s\n", strings.TrimPrefix(o, "pacman:"))
			}
		}
	}

	if len(rep.DirsKept) > 0 {
		fmt.Fprintln(opts.Stdout, "directories kept (contained untracked files or modifieds):")
		for _, d := range rep.DirsKept {
			fmt.Fprintf(opts.Stdout, "  %s\n", d)
		}
	}
	if len(m.SideEffects) > 0 {
		fmt.Fprintln(opts.Stdout, "install-time side effects fure did NOT reverse:")
		for binName, n := range m.SideEffects {
			fmt.Fprintf(opts.Stdout, "  %s (invoked %d time(s))\n", binName, n)
		}
	}
	if len(m.NewUsers) > 0 {
		fmt.Fprintf(opts.Stdout, "users added during install, kept in place: %s\n", strings.Join(m.NewUsers, ", "))
	}
	if len(m.NewGroups) > 0 {
		fmt.Fprintf(opts.Stdout, "groups added during install, kept in place: %s\n", strings.Join(m.NewGroups, ", "))
	}
	if len(m.NewModules) > 0 {
		fmt.Fprintf(opts.Stdout, "kernel modules loaded during install, still in kernel: %s\n", strings.Join(m.NewModules, ", "))
	}
	if len(m.NewListeners) > 0 {
		fmt.Fprintf(opts.Stdout, "sockets that newly listened during install (may still be bound by surviving daemons):\n")
		for _, l := range m.NewListeners {
			if l.Proto == "unix" {
				fmt.Fprintf(opts.Stdout, "  unix:%s\n", l.Addr)
			} else {
				fmt.Fprintf(opts.Stdout, "  %s://%s:%d\n", l.Proto, l.Addr, l.Port)
			}
		}
	}
	if len(m.SpawnedDaemons) > 0 {
		fmt.Fprintf(opts.Stdout, "spawned processes recorded (fure did NOT kill them):\n")
		for _, d := range m.SpawnedDaemons {
			state := "liveness unknown (recorded before start-time tracking)"
			if d.StartTime != 0 {
				if d.Alive() {
					state = "still running"
				} else {
					state = "exited"
				}
			}
			fmt.Fprintf(opts.Stdout, "  pid=%d [%s] %s\n", d.PID, state, d.Cmdline)
		}
	}
	if len(m.FileCapabilities) > 0 {
		fmt.Fprintf(opts.Stdout, "files that had Linux capabilities set (already deleted if CREATED; listed for audit):\n")
		for p, v := range m.FileCapabilities {
			fmt.Fprintf(opts.Stdout, "  %s  cap=%s\n", p, v)
		}
	}
	if m.IoUringSeen {
		fmt.Fprintln(opts.Stdout, "note: this install used io_uring — file ops through the ring were never tracked and are NOT in the list above.")
	}
	if m.TrackingIncomplete {
		fmt.Fprintln(opts.Stdout, "note: tracking was incomplete — the install script exited while child processes were still running. Files they changed after that point were never tracked and are NOT in the list above.")
	}
	if len(rep.SkippedModified) > 0 && !opts.RestoreModified {
		fmt.Fprintln(opts.Stdout, "modified files left in place (re-run with --restore-modified to revert):")
		for _, p := range rep.SkippedModified {
			fmt.Fprintf(opts.Stdout, "  %s\n", p)
		}
	}
	for _, e := range rep.Errors {
		fmt.Fprintf(opts.Stderr, "  error: %s\n", e)
	}
	return rep, nil
}

// safeBackupPath validates that backup is a single basename confined to
// the package's backup directory and that the backup file is a regular
// file (not a symlink planted in the store).
func safeBackupPath(pkgName, backup string) (string, error) {
	if backup == "" || backup == "." || backup == ".." ||
		filepath.Base(backup) != backup ||
		strings.ContainsAny(backup, `/\`) ||
		strings.ContainsRune(backup, 0) {
		return "", fmt.Errorf("unsafe backup name %q", backup)
	}
	src := filepath.Join(manifest.BackupDir(pkgName), backup)
	fi, err := os.Lstat(src)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("backup %q is not a regular file", backup)
	}
	return src, nil
}

// restoreMetadata applies mode + owner + xattrs recorded on the manifest
// entry back onto f.Path. Each sub-step errors independently so a chmod
// failure doesn't stop an xattr restore. Errors are appended to errs.
// Returns true when no new errors were recorded.
func restoreMetadata(f manifest.File, errs *[]string) bool {
	before := len(*errs)
	// hasRealPreMode guards every metadata branch below. A string
	// that parses to octal 0 ("", "0", "00", "0o0", …) means "the
	// recorded pre-image carries no useful mode info" — most often
	// a plumbing bug where ModeBits never got piped through. Treat
	// that the same as no pre-image: don't chmod to 000, don't
	// reconcile xattrs against a zero baseline, don't chown. The
	// explicit bug this guards against: installer.go's
	// prescan.Entry -> tracker.PrescanEntry conversion once dropped
	// the ModeBits field, so every prescanned .bashrc got
	// pre_mode:"00" on the manifest, and uninstall --restore-
	// modified chmod'd them all to 000 (and stripped every xattr).
	hasRealPreMode := f.PreMode != "" && !isZeroMode(f.PreMode)
	if !hasRealPreMode {
		return len(*errs) == before
	}

	// Resolve the parent through pinned O_PATH directory fds (no symlink
	// traversal), then pin the final inode itself with O_PATH|O_NOFOLLOW.
	// Metadata ops run on /proc/self/fd/<pinnedFD>, so a user replacing the
	// path or an ancestor with a symlink can neither redirect chmod/chown/
	// xattr at a victim nor race the operation onto a different inode.
	parent, err := openSafeParent(f.Path, false)
	if err != nil {
		*errs = append(*errs, fmt.Sprintf("restore metadata %s: %v", f.Path, err))
		return false
	}
	defer parent.Close()
	fd, st, err := parent.openFinalPinned()
	if err != nil {
		*errs = append(*errs, fmt.Sprintf("restore metadata %s: %v", f.Path, err))
		return false
	}
	defer syscall.Close(fd)
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		*errs = append(*errs, fmt.Sprintf("restore metadata %s: refusing to operate on a symlink", f.Path))
		return false
	}
	pinned := "/proc/self/fd/" + strconv.Itoa(fd)

	if err := chmodFromString(pinned, f.PreMode); err != nil {
		*errs = append(*errs, fmt.Sprintf("restore mode %s: %v", f.Path, err))
	}
	// Only chown if we have a usable non-zero uid/gid. 0,0 is ambiguous —
	// could be "unset" or "really root" — and we almost always run as the
	// owner anyway, so changing to 0 silently would be the wrong move.
	// root can restore any owner; a non-root user can still restore the
	// group of a file they own (e.g. undoing `chgrp`), so attempt chown
	// when the recorded pre-image owner is the invoking user.
	if f.PreUID != 0 || f.PreGID != 0 {
		if os.Geteuid() == 0 || f.PreUID == os.Geteuid() {
			if err := os.Chown(pinned, f.PreUID, f.PreGID); err != nil {
				*errs = append(*errs, fmt.Sprintf("restore owner %s: %v", f.Path, err))
			}
		}
	}
	// Reconcile xattrs only when we actually have a baseline (guarded
	// above by hasRealPreMode).
	if err := util.ReconcileXattrs(pinned, f.PreXattrs); err != nil {
		*errs = append(*errs, fmt.Sprintf("restore xattrs %s: %v", f.Path, err))
	}
	return len(*errs) == before
}

// isZeroMode reports whether a recorded PreMode string represents
// mode 0 — the shape it takes when the plumbing dropped it.
func isZeroMode(mode string) bool {
	n, err := strconv.ParseUint(mode, 8, 32)
	return err == nil && n == 0
}

// chmodFromString parses an octal mode string ("0644", "04755") and
// applies it, translating Unix special bits into the os.FileMode flags
// os.Chmod requires (setuid/setgid/sticky).
func chmodFromString(path, mode string) error {
	n, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return err
	}
	if n > 0o7777 {
		return fmt.Errorf("invalid mode %q", mode)
	}
	return os.Chmod(path, util.FileModeFromUnix(uint32(n)))
}

// firstForeignOwnedPath walks the manifest's CREATED entries and returns
// the first path whose on-disk owner isn't the current user, with the
// owner's uid as a decimal string. Returns "" if nothing's foreign-owned
// or if any stat fails (we assume best effort).
func firstForeignOwnedPath(m *manifest.Manifest) (string, string) {
	me := os.Geteuid()
	for _, f := range m.Files {
		if f.Op != manifest.Created {
			continue
		}
		st, err := os.Lstat(f.Path)
		if err != nil {
			continue
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if int(sys.Uid) != me {
			return fmt.Sprintf("%d", sys.Uid), f.Path
		}
	}
	return "", ""
}

// otherPackageOwners scans every installed manifest except `self` and
// returns a map from path -> package names that claim it. Used so an
// uninstall of one package doesn't delete a file another install also uses.
func otherPackageOwners(self string) (map[string][]string, error) {
	out := map[string][]string{}
	idx, err := manifest.LoadIndex()
	if err != nil {
		return nil, fmt.Errorf("load package index: %w", err)
	}
	names := map[string]bool{}
	for name := range idx.Packages {
		names[name] = true
	}
	// Do not rely solely on index.json: if the index is missing/corrupt
	// (LoadIndex treats a missing file as empty), scanning the package
	// directory still finds every installed manifest. Any package entry
	// that cannot be loaded aborts the ownership check rather than
	// silently treating its files as unowned.
	entries, rdErr := os.ReadDir(paths.PackagesDir())
	if rdErr != nil && !os.IsNotExist(rdErr) {
		return nil, fmt.Errorf("scan package dir: %w", rdErr)
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names[e.Name()] = true
	}
	for name := range names {
		if name == self {
			continue
		}
		m, err := manifest.Load(name)
		if err != nil {
			return nil, fmt.Errorf("load manifest for %q: %w", name, err)
		}
		for _, f := range m.Files {
			if f.Op == manifest.Created {
				out[f.Path] = append(out[f.Path], name)
			}
		}
	}
	return out, nil
}

// servicePlan is what planServiceCleanup computes once from the manifest.
// units: systemd unit names (filename with .service/.timer/... kept) to
// stop + disable. systemdReload/udevReload/cronReload: whether we need
// to poke each daemon after the files are gone.
type servicePlan struct {
	units         []string
	systemdReload bool
	udevReload    bool
	cronReload    bool
}

// planServiceCleanup inspects the CREATED files of the manifest and
// decides which services/daemons are touched by the uninstall.
// Only files on their way out count — modified files are left as-is
// (we don't disable a service just because a drop-in changed).
func planServiceCleanup(m *manifest.Manifest) servicePlan {
	plan := servicePlan{}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if f.IsDir || f.Op != manifest.Created {
			continue
		}
		dir, base := filepath.Dir(f.Path), filepath.Base(f.Path)
		// Systemd units — only the primary system paths; .wants/.requires
		// symlinks will fall out naturally after disable + daemon-reload.
		if isSystemdDir(dir) && isSystemdUnit(base) {
			if !seen[base] {
				plan.units = append(plan.units, base)
				seen[base] = true
			}
			plan.systemdReload = true
			continue
		}
		// Udev rules.
		if dir == "/etc/udev/rules.d" || dir == "/lib/udev/rules.d" || dir == "/usr/lib/udev/rules.d" {
			plan.udevReload = true
			continue
		}
		// Cron drops.
		if dir == "/etc/cron.d" {
			plan.cronReload = true
		}
	}
	sort.Strings(plan.units)
	return plan
}

func isSystemdDir(dir string) bool {
	switch dir {
	case "/etc/systemd/system",
		"/usr/lib/systemd/system",
		"/lib/systemd/system":
		return true
	}
	return false
}

func isSystemdUnit(name string) bool {
	for _, ext := range []string{".service", ".socket", ".timer", ".path", ".target", ".mount", ".automount"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// systemctl runs the given systemctl verb on an argument. It returns
// nil if systemctl isn't installed (the unit path then just doesn't
// exist on this system; nothing to clean up).
func systemctl(args ...string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	return runCmd("systemctl", args...)
}

func runCmd(name string, args ...string) error {
	if _, err := exec.LookPath(name); err != nil {
		return nil
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run()
}

// currentContainsAddedLines reports whether the on-disk file at path
// contains the exact block of appended lines anywhere. Matches
// removeAppendedLines' two accepted forms (with and without a trailing
// newline on the final line).
func currentContainsAddedLines(path string, added []string) bool {
	p, err := openSafeParent(path, false)
	if err != nil {
		return false
	}
	defer p.Close()
	data, err := readPinnedRegular(p, maxInPlaceEditBytes)
	if err != nil {
		return false
	}
	return findAddedBlock(string(data), added) >= 0
}

// findAddedBlock returns the start index of the appended block in content,
// or -1 if not found. Checks the two forms the install may have produced.
func findAddedBlock(content string, added []string) int {
	with := strings.Join(added, "\n") + "\n"
	if i := strings.Index(content, with); i >= 0 {
		return i
	}
	without := strings.Join(added, "\n")
	return strings.Index(content, without)
}

const maxInPlaceEditBytes int64 = 16 << 20

// removeAppendedLines removes the exact block of appended lines from path,
// wherever it appears (install appended at the tail, but the user may have
// added more content afterwards — we still strip only our own additions).
// Returns (true, nil) on success, (false, nil) if the block isn't found
// verbatim (user reformatted it; fall back to whole-file restore).
func removeAppendedLines(path string, added []string) (bool, error) {
	// Walk the parent without following symlinks, then open the final
	// component with O_NOFOLLOW. This closes both the "swap file for a
	// symlink to /etc/shadow" and "swap a parent dir for a symlink" races.
	parent, err := openSafeParent(path, false)
	if err != nil {
		return false, err
	}
	defer parent.Close()
	fd, err := syscall.Openat(parent.fd, parent.base, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("not a regular file")
	}
	if st.Size() > maxInPlaceEditBytes {
		return false, fmt.Errorf("file too large")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxInPlaceEditBytes+1))
	if err != nil {
		return false, err
	}
	if int64(len(data)) > maxInPlaceEditBytes {
		return false, fmt.Errorf("file too large")
	}
	content := string(data)
	// Prefer the newline-terminated form so the preceding line's newline
	// is kept and the overall line structure stays intact.
	for _, block := range []string{strings.Join(added, "\n") + "\n", strings.Join(added, "\n")} {
		i := strings.Index(content, block)
		if i < 0 {
			continue
		}
		trimmed := content[:i] + content[i+len(block):]
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return false, err
		}
		if err := f.Truncate(0); err != nil {
			return false, err
		}
		if _, err := f.Write([]byte(trimmed)); err != nil {
			return false, err
		}
		if err := f.Close(); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}
