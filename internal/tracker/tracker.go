// Package tracker runs a command under `strace -f` and turns the resulting
// stream of filesystem syscalls into a per-path classification of CREATED /
// MODIFIED / DELETED, with pre-image backups where possible.
//
// Pre-image accuracy caveat (documented, not a bug): strace reports a syscall
// line after the syscall has returned, so for openat() with O_TRUNC or a
// create-over-existing the truncation has already happened by the time our
// snapshot runs. For the common append case (O_APPEND without O_TRUNC) and
// for later-write syscalls (write/pwrite), the pre-image we capture is
// correct, because the data write happens after the open line.
package tracker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/parser"
	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/ptracer"
	"github.com/l1c7/fure/internal/util"
)

// runPtrace dispatches to our own ptrace syscall-entry tracer. Mapped to
// package ptracer's shapes (which are identical by field but not by type).
func runPtrace(opts Options, backupDir string) (*Result, error) {
	ppre := make(map[string]*ptracer.PrescanEntry, len(opts.Prescan))
	for k, v := range opts.Prescan {
		ppre[k] = &ptracer.PrescanEntry{
			Exists:           v.Exists,
			SHA256:           v.SHA256,
			Mode:             v.Mode,
			ModeBits:         v.ModeBits,
			IsDir:            v.IsDir,
			IsLink:           v.IsLink,
			UID:              v.UID,
			GID:              v.GID,
			Xattrs:           v.Xattrs,
			Backup:           v.Backup,
			BackupUnreliable: v.BackupUnreliable,
		}
	}
	res, err := ptracer.Run(ptracer.Options{
		Command: opts.Command,
		WorkDir: opts.WorkDir,
		Stdout:  opts.Stdout,
		Stderr:  opts.Stderr,
		LogPath: opts.LogPath,
		Env:     opts.Env,
		Timeout: opts.Timeout,
		Ctx:     opts.Ctx,
		Prescan: ppre,
	}, backupDir)
	if err != nil {
		return nil, err
	}
	return &Result{
		Files:              res.Files,
		BackupDir:          res.BackupDir,
		ExitErr:            res.ExitErr,
		IoUringSeen:        res.IoUringSeen,
		EvadedChecks:       res.EvadedChecks,
		SideEffects:        res.SideEffects,
		SideEffectCalls:    res.SideEffectCalls,
		OutboundConnects:   res.OutboundConnects,
		TrackingIncomplete: res.TrackingIncomplete,
		SpawnedDaemons:     res.SpawnedDaemons,
	}, nil
}

type touched struct {
	preExists bool
	preSHA    string
	preStat   *util.StatInfo
	backup    string // relative name inside backupDir, if copied

	// snapshotDone is set the first time snapshot() is attempted on a
	// path, so we don't re-snapshot a file that showed up *during* the
	// install and wrongly flip preExists to true.
	snapshotDone bool

	// prescanned marks paths whose pre-image was captured by the prescan
	// pass before the install ran. For those, the in-flight snapshot
	// function short-circuits and the backup is trusted (no race).
	prescanned bool

	// btimeKnown records that FileBirthTime succeeded for this path.
	// createdDuringInstall is set when the file's birth time is after the
	// install started. The strace fallback only sees events after the
	// syscall returned, so a freshly created file already looks like an
	// existing empty file in the post-syscall snapshot; btime is what
	// lets classify() tell the two apart.
	btimeKnown           bool
	createdDuringInstall bool

	// backupUnreliable is set when a pre-existing regular file had no
	// usable backup copy (oversized pre-image, copy failure, ...).
	backupUnreliable bool

	firstOp parser.Op // the first event we saw for this path; drives classification
}

type Options struct {
	Command []string
	WorkDir string
	Stdout  io.Writer
	Stderr  io.Writer
	LogPath string
	// Env, if non-nil, overrides the child's environment. Used by the
	// installer to pin HOME to the invoking user's home when fure is
	// running via sudo.
	Env []string

	// Timeout, if > 0, kills the install process group when exceeded.
	Timeout time.Duration

	// Ctx, if non-nil, is watched for cancellation (e.g. SIGINT on the
	// outer fure process). On cancel the install process group is
	// SIGKILL'd and Run returns.
	Ctx context.Context

	// Prescan maps absolute paths to their pre-install state (captured by
	// package prescan). Entries cover the "likely-modified" config files
	// the tracer race tends to clobber; any touched path present here is
	// classified against this trusted baseline instead of the racy
	// in-flight snapshot.
	Prescan map[string]*PrescanEntry
}

// PrescanEntry is tracker's view of a prescan.Entry. Kept as a local type
// so package tracker doesn't import prescan (would be a cycle; prescan
// imports tracker for CopyFile).
type PrescanEntry struct {
	Exists           bool
	SHA256           string
	Mode             string
	ModeBits         os.FileMode
	IsDir            bool
	IsLink           bool
	UID              int
	GID              int
	Xattrs           map[string]string
	Backup           string
	BackupUnreliable bool
}

type Result struct {
	Files     []manifest.File
	BackupDir string
	// ExitErr is non-nil when the traced install command exited non-zero.
	// Tracker still returns the files it observed; installer decides what
	// to do with a partial install.
	ExitErr error

	// Non-filesystem observations from ptracer. The strace path leaves
	// them empty — strace sees these too but we don't currently parse
	// them out of the log (left as a TODO for the strace fallback).
	IoUringSeen        bool
	EvadedChecks       []string
	SideEffects        map[string]int
	SideEffectCalls    []manifest.SideEffectCall
	OutboundConnects   []manifest.OutboundConnect
	TrackingIncomplete bool
	SpawnedDaemons     []manifest.Daemon
}

func Run(opts Options, backupDir string) (*Result, error) {
	if len(opts.Command) == 0 {
		return nil, errors.New("tracker: empty command")
	}
	// Default: our own ptrace syscall-entry tracer (fixes the strace race).
	// Opt out with FURE_USE_STRACE=1 to fall back to the strace path.
	if os.Getenv("FURE_USE_STRACE") != "1" {
		return runPtrace(opts, backupDir)
	}
	if _, err := exec.LookPath("strace"); err != nil {
		return nil, errors.New("strace not found in PATH; install it (e.g. `apt install strace`)")
	}
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return nil, err
	}

	straceR, straceW, err := os.Pipe()
	if err != nil {
		return nil, err
	}

	// ExtraFiles[0] lands at fd 3 in the child; strace -o /dev/fd/3 writes there.
	args := []string{
		"-f", "-qq", "-y",
		"-s", "4096",
		"-e", "trace=%file,%process,fchdir",
		"-o", "/dev/fd/3",
		"--",
	}
	args = append(args, opts.Command...)

	cmd := exec.Command("strace", args...)
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.Dir = opts.WorkDir
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	}
	cmd.ExtraFiles = []*os.File{straceW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	initialCWD := opts.WorkDir
	if initialCWD == "" {
		initialCWD, _ = os.Getwd()
	}

	// Record the install start time before spawning strace. File birth
	// times after this instant belong to files created by the install;
	// used by classify() to compensate for post-syscall snapshots.
	installStart := time.Now()
	if err := cmd.Start(); err != nil {
		straceR.Close()
		straceW.Close()
		return nil, err
	}
	straceW.Close()

	var timeoutTimer *time.Timer
	var timedOut, interrupted atomic.Bool
	pgid := cmd.Process.Pid
	if opts.Timeout > 0 {
		timeoutTimer = time.AfterFunc(opts.Timeout, func() {
			timedOut.Store(true)
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		})
		defer timeoutTimer.Stop()
	}
	if opts.Ctx != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-opts.Ctx.Done():
				interrupted.Store(true)
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			case <-done:
			}
		}()
	}

	var logW io.Writer = io.Discard
	if opts.LogPath != "" {
		f, err := os.Create(opts.LogPath)
		if err == nil {
			defer f.Close()
			logW = f
		}
	}

	p := parser.New(initialCWD)
	byPath := map[string]*touched{}
	var scratch []parser.Event

	// Seed byPath with prescan entries so their pre-image data wins over
	// any in-flight snapshot the tracer would otherwise take.
	for path, pe := range opts.Prescan {
		t := &touched{prescanned: true}
		if pe.Exists {
			t.preExists = true
			t.preSHA = pe.SHA256
			t.backup = pe.Backup
			t.backupUnreliable = pe.BackupUnreliable
			// Synthesize preStat so the manifest gets PreMode/PreUID/
			// PreGID/PreXattrs for prescanned dotfiles too (matches
			// ptracer.Run). Without this, --restore-modified under the
			// strace fallback restored bytes but lost metadata.
			t.preStat = &util.StatInfo{
				Mode:   pe.ModeBits,
				IsDir:  pe.IsDir,
				IsLink: pe.IsLink,
				UID:    pe.UID,
				GID:    pe.GID,
				Xattrs: pe.Xattrs,
			}
		}
		byPath[path] = t
	}

	maxBackupBytes := maxBackupBytes()
	snapshot := func(path string, t *touched) {
		if t.prescanned || t.snapshotDone {
			return
		}
		t.snapshotDone = true
		st, err := util.Stat(path)
		if err != nil {
			return
		}
		t.preExists = true
		t.preStat = st
		// The event was reported after the syscall ran, so a file created
		// by this syscall already exists in the snapshot. Compare btime
		// with installStart to distinguish it from an existing file.
		if bt, ok := util.FileBirthTime(path); ok {
			t.btimeKnown = true
			if !bt.Before(installStart) {
				t.createdDuringInstall = true
			}
		}
		if st.IsDir || st.IsLink {
			return
		}
		h, _ := util.SHA256File(path)
		if h != "" {
			t.preSHA = h
		}
		// Skip copying huge pre-images; drift detection still works via the
		// hash, and the entry will be marked backup_unreliable so the
		// uninstaller refuses to restore from a backup we don't have.
		if maxBackupBytes > 0 && st.Size > maxBackupBytes {
			t.backupUnreliable = true
			return
		}
		name := util.BackupFilename(path)
		dst := filepath.Join(backupDir, name)
		if err := CopyFile(path, dst); err == nil {
			t.backup = name
		} else {
			// Pre-image bytes are unavailable; mark the entry so the
			// uninstaller won't mistake a metadata-only revert for a
			// content restore.
			t.backupUnreliable = true
		}
	}

	scanner := bufio.NewScanner(straceR)
	scanner.Buffer(make([]byte, 1<<16), 1<<22)
	renameSrc := map[int]string{}
	for scanner.Scan() {
		line := scanner.Text()
		fmt.Fprintln(logW, line)
		scratch = p.Feed(line, scratch[:0])
		for _, ev := range scratch {
			evPath := trackerEventPath(ev)
			if ev.Op == parser.OpRenameSrc {
				renameSrc[ev.PID] = evPath
			}
			if paths.IsBlacklisted(evPath) {
				if ev.Op == parser.OpRenameDst {
					delete(renameSrc, ev.PID)
				}
				continue
			}
			t, ok := byPath[evPath]
			if !ok {
				t = &touched{}
				byPath[evPath] = t
				snapshot(evPath, t)
			}
			if t.firstOp == "" {
				t.firstOp = ev.Op
			}
			if ev.Op == parser.OpRenameDst {
				if src, ok := renameSrc[ev.PID]; ok {
					if fi, err := os.Lstat(evPath); err == nil && fi.IsDir() {
						remapRenamedDir(byPath, src, evPath)
					}
					delete(renameSrc, ev.PID)
				}
			}
		}
	}

	waitErr := cmd.Wait()
	straceR.Close()

	if scanErr := scanner.Err(); scanErr != nil {
		return nil, fmt.Errorf("read strace output: %w", scanErr)
	}
	switch {
	case timedOut.Load():
		waitErr = fmt.Errorf("install timed out after %s", opts.Timeout)
	case interrupted.Load():
		waitErr = errors.New("install interrupted")
	}
	if waitErr != nil {
		fmt.Fprintf(opts.Stderr, "fure: install command exited with error: %v\n", waitErr)
	}

	result := &Result{BackupDir: backupDir, ExitErr: waitErr}
	allPaths := make([]string, 0, len(byPath))
	for k := range byPath {
		allPaths = append(allPaths, k)
	}
	sort.Strings(allPaths)

	for _, path := range allPaths {
		t := byPath[path]
		postExists := util.Exists(path)
		op, keep := classify(t, postExists)
		if !keep {
			continue
		}

		f := manifest.File{Path: path, Op: op}
		if st, err := util.Stat(path); err == nil {
			f.Mode = fmt.Sprintf("0%o", uint32(st.Mode))
			f.IsDir = st.IsDir
			f.IsLink = st.IsLink
		} else if op == manifest.Deleted && t.preStat != nil {
			f.Mode = fmt.Sprintf("0%o", uint32(t.preStat.Mode))
			f.IsDir = t.preStat.IsDir
			f.IsLink = t.preStat.IsLink
		}

		switch op {
		case manifest.Created:
			if !f.IsDir && !f.IsLink {
				if h, _ := util.SHA256File(path); h != "" {
					f.SHA256 = h
				}
			} else if f.IsLink {
				if h, _ := util.SHA256File(path); h != "" {
					f.SHA256 = h
				}
			}
		case manifest.Modified:
			f.PreSHA256 = t.preSHA
			if h, _ := util.SHA256File(path); h != "" {
				f.PostSHA256 = h
			}
			// Metadata capture for Modified files. Mirrors ptracer: always
			// take mode + owner + xattrs on Modified so uninstall can revert
			// chmod/chown/chgrp/setxattr even when they coincide.
			if t.preStat != nil {
				f.PreMode = fmt.Sprintf("0%o", uint32(t.preStat.Mode))
				f.PreUID = t.preStat.UID
				f.PreGID = t.preStat.GID
				if len(t.preStat.Xattrs) > 0 {
					f.PreXattrs = t.preStat.Xattrs
				}
			}
			contentUnchanged := f.PreSHA256 != "" && f.PreSHA256 == f.PostSHA256
			if contentUnchanged && !t.prescanned {
				// The in-flight snapshot copy raced with the install and
				// captured the post-write content. Prescan-backed entries
				// don't hit this branch — their pre-image was taken before
				// the install started.
				f.BackupUnreliable = true
				if t.backup != "" {
					os.Remove(filepath.Join(backupDir, t.backup))
				}
			} else if t.backupUnreliable && !contentUnchanged {
				// Pre-existing content changed but we have no usable
				// pre-image copy (oversized or unreadable). Refuse to
				// pretend a metadata-only restore is sufficient.
				f.BackupUnreliable = true
				if t.backup != "" {
					os.Remove(filepath.Join(backupDir, t.backup))
				}
			} else {
				f.Backup = t.backup
			}
		case manifest.Deleted:
			f.PreSHA256 = t.preSHA
			f.Backup = t.backup
			f.BackupUnreliable = t.backupUnreliable
			if t.preStat != nil {
				f.PreMode = fmt.Sprintf("0%o", uint32(t.preStat.Mode))
				f.PreUID = t.preStat.UID
				f.PreGID = t.preStat.GID
				if len(t.preStat.Xattrs) > 0 {
					f.PreXattrs = t.preStat.Xattrs
				}
			}
		}

		result.Files = append(result.Files, f)
	}

	return result, nil
}

// classify decides CREATED / MODIFIED / DELETED based on the first syscall
// seen for a path. Returns keep=false when the touch should not be tracked
// (e.g. a pre-existing directory we merely wrote into).
//
// Note: this is the strace fallback. Events arrive after the syscall has
// returned, so the pre-image snapshot is racy (documented in README).
// Creation-like ops therefore keep requiring a non-empty pre-image hash to
// call an existing path MODIFIED; a snapshot taken after a fresh open sees
// the new file as empty, and treating every empty pre-image as pre-existing
// would classify every created file as MODIFIED. Genuine writes through a
// symlink are resolved to the target path before reaching classify, so the
// target's real pre-image is what gets consulted.
func classify(t *touched, postExists bool) (manifest.FileOp, bool) {
	// Transient files (created and removed during install) -> skip.
	switch t.firstOp {
	case parser.OpCreateTrunc, parser.OpCreate, parser.OpCreateAppend:
		// btime distinguishes a freshly created file (which already
		// exists in the post-syscall snapshot) from a pre-existing file
		// opened for append/truncate. Without btime we conservatively
		// treat an existing snapshot as pre-existing (a new file may be
		// left behind, but an existing file is never deleted).
		if t.createdDuringInstall {
			if postExists {
				return manifest.Created, true
			}
			return manifest.Deleted, false
		}
		// If the path existed when we snapshotted, call it modified —
		// including a pre-existing empty file or symlink target, whose
		// pre-image hash may be sha256Empty or absent. Excluding those
		// made uninstall delete an existing zero-byte dotfile (or
		// misclassify a symlink write) instead of restoring it.
		if t.preExists {
			if !postExists {
				return manifest.Deleted, true
			}
			return manifest.Modified, true
		}
		if postExists {
			return manifest.Created, true
		}
		return manifest.Deleted, false
	case parser.OpMkdir, parser.OpLinkDst, parser.OpRenameDst:
		// These are snapshot AFTER the syscall in the strace fallback, so
		// a freshly created directory/link already exists at snapshot
		// time and has no content hash. Use btime when available to spot
		// it; otherwise fall back to requiring a non-empty preSHA.
		if t.createdDuringInstall {
			if postExists {
				return manifest.Created, true
			}
			return manifest.Deleted, false
		}
		if t.preExists && t.btimeKnown {
			// The path truly predates the install. A failed mkdir on an
			// existing directory is a no-op, not a change.
			if t.firstOp == parser.OpMkdir {
				return "", false
			}
			if !postExists {
				return manifest.Deleted, true
			}
			return manifest.Modified, true
		}
		if t.preExists && t.preSHA != "" {
			if !postExists {
				return manifest.Deleted, true
			}
			return manifest.Modified, true
		}
		if postExists {
			return manifest.Created, true
		}
		return manifest.Deleted, false
	case parser.OpWrite, parser.OpTrunc, parser.OpChmod:
		if !postExists {
			return manifest.Deleted, true
		}
		return manifest.Modified, true
	case parser.OpUnlink, parser.OpRenameSrc:
		if postExists {
			// Something else wrote the path after unlink; treat as MODIFIED.
			return manifest.Modified, true
		}
		if !t.preExists {
			return "", false
		}
		return manifest.Deleted, true
	}
	return "", false
}

// trackerEventPath resolves symlinks in a strace event path before lookup.
// Paths that open/truncate/metadata syscalls follow to a target are resolved
// fully; unlink/rename/mkdir/symlink-style events keep the final component
// (the link itself) while still resolving symlinked parent directories.
func trackerEventPath(ev parser.Event) string {
	switch ev.Op {
	case parser.OpCreateTrunc, parser.OpCreateAppend, parser.OpCreate, parser.OpWrite, parser.OpTrunc, parser.OpChmod:
		return util.ResolveSymlinks(ev.Path, true)
	default:
		return util.ResolveSymlinks(ev.Path, false)
	}
}

// remapRenamedDir mirrors ptracer.remapRenamedDir for the strace fallback:
// move install-created paths under src to dst after a directory rename.
//
// The strace fallback snapshots AFTER each syscall, so a newly created file
// or directory already exists at snapshot time and gets preExists=true.
// However, a successful mkdir event proves the source directory did not
// exist before (mkdir fails with EEXIST otherwise), so everything under it
// was necessarily created during this install. Those entries are reset to
// "did not exist" and moved to dst, including the root entry.
func remapRenamedDir(byPath map[string]*touched, src, dst string) {
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)
	if src == dst {
		return
	}
	prefix := src + string(os.PathSeparator)
	srcT, ok := byPath[src]
	dirCreated := ok && srcT.firstOp == parser.OpMkdir
	type move struct {
		old, new string
		t        *touched
	}
	var moves []move
	for p, t := range byPath {
		if p == src || t.firstOp == "" {
			continue
		}
		if dirCreated {
			// Directory was freshly created by mkdir; its children cannot
			// predate the install despite post-syscall snapshots.
		} else if t.preExists {
			continue
		}
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		np := dst + strings.TrimPrefix(p, src)
		if _, exists := byPath[np]; exists {
			continue
		}
		if dirCreated {
			t.preExists = false
			t.preSHA = ""
			t.preStat = nil
			t.backup = ""
		}
		moves = append(moves, move{p, np, t})
	}
	if srcT != nil && srcT.firstOp != "" && (dirCreated || !srcT.preExists) {
		if dirCreated {
			srcT.preExists = false
			srcT.preSHA = ""
			srcT.preStat = nil
			srcT.backup = ""
		}
		moves = append(moves, move{src, dst, srcT})
	}
	for _, m := range moves {
		delete(byPath, m.old)
		byPath[m.new] = m.t
	}
}

// maxBackupBytes returns the pre-image copy limit in bytes. Defaults to
// 1 GiB; override via FURE_MAX_BACKUP_MB. 0 means "no limit". Raised
// from 100 MiB in v0.4: on a CoW filesystem the backup is a reflink and
// costs nothing, so the old cap was artificial; on a non-CoW fs the user
// can still constrain it via the env var.
func maxBackupBytes() int64 {
	if v := os.Getenv("FURE_MAX_BACKUP_MB"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err == nil {
			return n * 1024 * 1024
		}
	}
	return 1024 * 1024 * 1024
}

// CopyFile copies src to dst preserving mode. Used by the installer path to
// snapshot pre-images, and by the uninstaller to restore them.
//
// On copy-on-write filesystems (btrfs, xfs with reflink=1, bcachefs) we
// try FICLONE first — a zero-cost reflink that captures a stable snapshot
// of src even if src gets rewritten later. If the ioctl fails (wrong fs,
// cross-fs copy, kernel too old) we fall back to a regular byte copy.
// Either way, a short-circuited copy leaves no tmpfile behind.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, tmp, err := util.CreateTempSibling(dst, st.Mode().Perm())
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = out.Close()
			_ = os.Remove(tmp)
		}
	}()
	// Try reflink first. FICLONE is "copy whole file". Zero data moved;
	// src keeps its blocks, dst gets new references to them, writes to
	// either one allocate new blocks (CoW).
	const FICLONE = 0x40049409
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, out.Fd(), FICLONE, in.Fd()); errno == 0 {
		if err := out.Close(); err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			return err
		}
		cleanup = false
		return nil
	}
	// Reflink unavailable (ENOTSUP/EXDEV/EOPNOTSUPP/EINVAL on non-CoW
	// filesystems, EBADF if fds don't play together). Fall back.
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
