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
			Exists:   v.Exists,
			SHA256:   v.SHA256,
			Mode:     v.Mode,
			ModeBits: v.ModeBits,
			IsDir:    v.IsDir,
			IsLink:   v.IsLink,
			UID:      v.UID,
			GID:      v.GID,
			Xattrs:   v.Xattrs,
			Backup:   v.Backup,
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
	Exists   bool
	SHA256   string
	Mode     string
	ModeBits os.FileMode
	IsDir    bool
	IsLink   bool
	UID      int
	GID      int
	Xattrs   map[string]string
	Backup   string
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

	if err := cmd.Start(); err != nil {
		straceR.Close()
		straceW.Close()
		return nil, err
	}
	straceW.Close()

	var timeoutTimer *time.Timer
	timedOut := false
	interrupted := false
	pgid := cmd.Process.Pid
	if opts.Timeout > 0 {
		timeoutTimer = time.AfterFunc(opts.Timeout, func() {
			timedOut = true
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
				interrupted = true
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
	usedBackupNames := map[string]int{}
	var scratch []parser.Event

	// Seed byPath with prescan entries so their pre-image data wins over
	// any in-flight snapshot the tracer would otherwise take.
	for path, pe := range opts.Prescan {
		t := &touched{prescanned: true}
		if pe.Exists {
			t.preExists = true
			t.preSHA = pe.SHA256
			t.backup = pe.Backup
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
			return
		}
		name := uniqueBackupName(path, usedBackupNames)
		dst := filepath.Join(backupDir, name)
		if err := CopyFile(path, dst); err == nil {
			t.backup = name
		}
	}

	scanner := bufio.NewScanner(straceR)
	scanner.Buffer(make([]byte, 1<<16), 1<<22)
	for scanner.Scan() {
		line := scanner.Text()
		fmt.Fprintln(logW, line)
		scratch = p.Feed(line, scratch[:0])
		for _, ev := range scratch {
			if paths.IsBlacklisted(ev.Path) {
				continue
			}
			t, ok := byPath[ev.Path]
			if !ok {
				t = &touched{}
				byPath[ev.Path] = t
				snapshot(ev.Path, t)
			}
			if t.firstOp == "" {
				t.firstOp = ev.Op
			}
		}
	}

	waitErr := cmd.Wait()
	straceR.Close()

	if scanErr := scanner.Err(); scanErr != nil {
		return nil, fmt.Errorf("read strace output: %w", scanErr)
	}
	switch {
	case timedOut:
		waitErr = fmt.Errorf("install timed out after %s", opts.Timeout)
	case interrupted:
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
			if f.PreSHA256 != "" && f.PreSHA256 == f.PostSHA256 && !t.prescanned {
				// The in-flight snapshot copy raced with the install and
				// captured the post-write content. Prescan-backed entries
				// don't hit this branch — their pre-image was taken before
				// the install started.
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
		}

		result.Files = append(result.Files, f)
	}

	return result, nil
}

// classify decides CREATED / MODIFIED / DELETED based on the first syscall
// seen for a path. Returns keep=false when the touch should not be tracked
// (e.g. a pre-existing directory we merely wrote into).
//
// Rules:
//
//	First op is a creation-like op (truncating open, mkdir, link/symlink,
//	rename-dst, creat): the install owns this path. CREATED if it exists at
//	the end, DELETED if the install later removed it.
//
//	First op is create-or-append (openat O_CREAT without O_TRUNC): depends
//	on whether the file existed with content before — approximated by the
//	pre-image hash being non-empty. If it looked empty at snapshot time we
//	treat it as CREATED (safe: an empty file is cheap to recreate from a
//	backup if wrong).
//
//	First op is a modify-only op (write, truncate, chmod): MODIFIED, so
//	long as something actually changed.
//
//	First op is unlink / rename-src on a path we saw existing: DELETED.
func classify(t *touched, postExists bool) (manifest.FileOp, bool) {
	// Transient files (created and removed during install) -> skip.
	switch t.firstOp {
	case parser.OpCreateTrunc, parser.OpCreate, parser.OpMkdir,
		parser.OpLinkDst, parser.OpRenameDst:
		// If the path existed before the install (e.g. `echo x > ~/.zshrc`
		// truncates an existing file), we didn't create it — we modified
		// it. Record pre-image so uninstall --restore-modified works.
		if t.preExists && t.preSHA != "" {
			if !postExists {
				return manifest.Deleted, true
			}
			return manifest.Modified, true
		}
		if postExists {
			return manifest.Created, true
		}
		return manifest.Deleted, false // transient; don't record
	case parser.OpCreateAppend:
		// If the file had real content when we snapshotted, call it modified.
		if t.preExists && t.preSHA != "" && t.preSHA != sha256Empty {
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

// sha256 of empty bytes: files that look empty at snapshot time should not be
// treated as "had meaningful content before the install."
const sha256Empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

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
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, st.Mode().Perm())
	if err != nil {
		return err
	}
	// Try reflink first. FICLONE is "copy whole file". Zero data moved;
	// src keeps its blocks, dst gets new references to them, writes to
	// either one allocate new blocks (CoW).
	const FICLONE = 0x40049409
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, out.Fd(), FICLONE, in.Fd()); errno == 0 {
		if err := out.Close(); err != nil {
			os.Remove(tmp)
			return err
		}
		return os.Rename(tmp, dst)
	}
	// Reflink unavailable (ENOTSUP/EXDEV/EOPNOTSUPP/EINVAL on non-CoW
	// filesystems, EBADF if fds don't play together). Fall back.
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
