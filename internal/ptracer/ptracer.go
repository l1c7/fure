// Package ptracer is fure's syscall-entry tracer. It replaces the strace
// pipeline so pre-image snapshots happen BEFORE a traced syscall runs,
// eliminating the race that strace -o (post-return reporting) imposes.
//
// Model: fork the install under ptrace, wait for the post-exec stop, set
// TRACESYSGOOD + fork/clone/exec/vfork options, then loop forever on
// PTRACE_SYSCALL. Each wait returns a (pid, status). On syscall-stops we
// inspect registers, read any path arguments from child memory, and at
// *entry* we do the pre-image snapshot. On *exit* we record the return
// value and finalize the touch.
//
// Scope for v2: x86_64 Linux, the file-affecting syscalls installers
// actually use (open*, creat, mkdir*, rename*, link*, symlink*, unlink*,
// chmod*, truncate, chdir, fchdir). Multi-process (fork/clone/vfork).
package ptracer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/util"
)

// Options mirrors tracker.Options, kept separate so package tracker can
// adapt without import cycles.
type Options struct {
	Command []string
	WorkDir string
	Stdout  io.Writer
	Stderr  io.Writer
	LogPath string
	Env     []string // if non-nil, replaces the child's environment
	Timeout time.Duration
	Ctx     context.Context

	Prescan map[string]*PrescanEntry
}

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
	ExitErr   error

	// Signals the tracer picked up outside the file-op pipeline. Propagated
	// through tracker.Result to the installer, which stamps them on the
	// manifest's warnings/side-effects fields.
	IoUringSeen      bool
	EvadedChecks     []string
	SideEffects      map[string]int
	SideEffectCalls  []manifest.SideEffectCall
	OutboundConnects []manifest.OutboundConnect
	// TrackingIncomplete is true when the install script exited while
	// traced descendants were still alive. Run detaches them at that
	// point (so the install returns promptly) and marks the file list as
	// a lower bound: their syscalls after detach are not observed.
	TrackingIncomplete bool
	// SpawnedDaemons are the descendants still alive when the install
	// script exited and that Run detached.
	SpawnedDaemons []manifest.Daemon
}

type op string

const (
	opCreateTrunc  op = "CREATE_TRUNC"
	opCreateAppend op = "CREATE_APPEND"
	opWrite        op = "WRITE"
	opCreate       op = "CREATE"
	opMkdir        op = "MKDIR"
	opLinkDst      op = "LINK_DST"
	opRenameSrc    op = "RENAME_SRC"
	opRenameDst    op = "RENAME_DST"
	opUnlink       op = "UNLINK"
	opChmod        op = "CHMOD"
	opTrunc        op = "TRUNC"
)

type touched struct {
	preExists bool
	preSHA    string
	preStat   *util.StatInfo
	backup    string
	// snapshotDone is true once snapshotIfNew has run for the path, whether
	// or not the file existed. This stops a later syscall-entry on the
	// same path from re-snapshotting *after* an earlier syscall created
	// it — which would wrongly flip preExists to true and let the
	// classifier call a brand-new file "Modified".
	snapshotDone     bool
	prescanned       bool
	backupUnreliable bool
	firstOp          op
}

type tracee struct {
	pid int
	// attached is false until this tracee has consumed its initial
	// attach-stop (SIGSTOP delivered by the kernel when TRACEFORK /
	// TRACECLONE adopts it). The first signal we see on a new tracee
	// MUST be swallowed with signal 0 — forwarding it as SIGSTOP would
	// leave the tracee permanently stopped, which is the exact symptom
	// the "detached-daemon hang + stopped orphans" report described.
	attached bool
	// pendingPath carries the resolved absolute path from syscall-entry to
	// syscall-exit, so we only act on successful syscalls. pendingSyscall
	// is the syscall number we expect to see at the exit stop; a mismatch
	// means a signal or other interleaving confused us and we drop the
	// pending event rather than mis-pair entry/exit.
	pendingPath    string
	pendingPath2   string
	pendingOp      op
	pendingOp2     op
	pendingSyscall uint64
}

// Run is the ptracer's main entry point. It mirrors tracker.Run's signature.
func Run(opts Options, backupDir string) (*Result, error) {
	if len(opts.Command) == 0 {
		return nil, errors.New("ptracer: empty command")
	}
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return nil, err
	}

	// ptrace binds to an OS thread; we must stay on it for the whole run.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cmd := exec.Command(opts.Command[0], opts.Command[1:]...)
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.Dir = opts.WorkDir
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true, Setpgid: true}

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	// Child exec'd and SIGSTOP'd itself for the tracer; we take over below.

	rootPID := cmd.Process.Pid

	// Prepare log sink.
	var logW io.Writer = io.Discard
	if opts.LogPath != "" {
		f, err := os.Create(opts.LogPath)
		if err == nil {
			defer f.Close()
			logW = f
		}
	}

	st := &state{
		rootPID:     rootPID,
		tracees:     map[int]*tracee{rootPID: {pid: rootPID, attached: true}},
		byPath:      map[string]*touched{},
		usedBackups: map[string]int{},
		backupDir:   backupDir,
		maxBackup:   maxBackupBytes(),
		log:         logW,
	}
	// Seed prescan. Also synthesize a util.StatInfo from the prescan
	// data so the downstream "capture Pre* metadata on Modified"
	// branch — which gates on t.preStat != nil — stamps the manifest
	// correctly for prescanned dotfiles. Previously PreMode/PreUID/
	// PreGID/PreXattrs were missing for every prescanned entry
	// because we left preStat nil.
	for p, pe := range opts.Prescan {
		t := &touched{prescanned: true}
		if pe.Exists {
			t.preExists = true
			t.preSHA = pe.SHA256
			t.backup = pe.Backup
			t.backupUnreliable = pe.BackupUnreliable
			t.preStat = &util.StatInfo{
				Mode:   pe.ModeBits,
				IsDir:  pe.IsDir,
				IsLink: pe.IsLink,
				UID:    pe.UID,
				GID:    pe.GID,
				Xattrs: pe.Xattrs,
			}
		}
		st.byPath[p] = t
	}

	// First wait: the kernel delivered an initial stop at the end of exec.
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(rootPID, &ws, 0, nil); err != nil {
		return nil, fmt.Errorf("initial wait: %w", err)
	}
	// Set options: follow children, distinguish syscall-stops.
	const opts2 = syscall.PTRACE_O_TRACESYSGOOD |
		syscall.PTRACE_O_TRACEFORK |
		syscall.PTRACE_O_TRACEVFORK |
		syscall.PTRACE_O_TRACECLONE |
		syscall.PTRACE_O_TRACEEXEC
	if err := syscall.PtraceSetOptions(rootPID, opts2); err != nil {
		return nil, fmt.Errorf("set options: %w", err)
	}
	if err := syscall.PtraceSyscall(rootPID, 0); err != nil {
		return nil, fmt.Errorf("resume: %w", err)
	}

	// Install timeout AND outer-process SIGINT both tear the whole
	// tracee tree down. The naive "kill the install's process group"
	// doesn't reach a tracee that called setsid / daemon() / setpgid,
	// which is exactly how malware (and legitimate installers like
	// systemd units and nohup) detach — the pgid kill would miss them
	// and the trace loop would sit in Wait4 forever. So we SIGKILL
	// the pgid AND every individual tracee we know about.
	var timedOut, interrupted atomic.Bool
	pgid := rootPID
	killAll := func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		st.mu.Lock()
		pids := make([]int, 0, len(st.tracees))
		for pid := range st.tracees {
			pids = append(pids, pid)
		}
		st.mu.Unlock()
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	if opts.Timeout > 0 {
		timer := time.AfterFunc(opts.Timeout, func() {
			timedOut.Store(true)
			killAll()
		})
		defer timer.Stop()
	}
	if opts.Ctx != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-opts.Ctx.Done():
				interrupted.Store(true)
				killAll()
			case <-done:
			}
		}()
	}

	exitErr := traceLoop(st)
	// If the root exited while descendants were still alive (a daemon or
	// background service), traceLoop stops immediately instead of waiting
	// for the daemon's lifetime. Detach those tracees cleanly and flag the
	// manifest as a lower bound. A synchronous child (including setsid
	// --wait) has already exited by the time the root does, so the normal
	// path stays complete.
	if errors.Is(exitErr, errRootLiveTracees) {
		detachLiveTracees(st)
	}

	// Wait for the top-level exec.Cmd bookkeeping. The exit status we care
	// about is the root's.
	_ = cmd.Wait()

	result := &Result{
		BackupDir:          backupDir,
		TrackingIncomplete: errors.Is(exitErr, errRootLiveTracees),
	}
	switch {
	case timedOut.Load():
		result.ExitErr = fmt.Errorf("install timed out after %s", opts.Timeout)
	case interrupted.Load():
		result.ExitErr = errors.New("install interrupted")
	case exitErr != nil && !errors.Is(exitErr, errAllDone) && !errors.Is(exitErr, errRootLiveTracees):
		result.ExitErr = exitErr
	case st.rootExitStatus != 0:
		result.ExitErr = fmt.Errorf("install exited with status %d", st.rootExitStatus)
	}

	// Finalize: classify every touched path.
	allPaths := make([]string, 0, len(st.byPath))
	for p := range st.byPath {
		allPaths = append(allPaths, p)
	}
	sort.Strings(allPaths)

	for _, p := range allPaths {
		t := st.byPath[p]
		if t.firstOp == "" {
			// prescan-only entry that was never touched; skip.
			continue
		}
		if paths.IsBlacklisted(p) {
			continue
		}
		postExists := util.Exists(p)
		mop, keep := classify(t, postExists)
		if !keep {
			continue
		}
		f := manifest.File{Path: p, Op: mop}
		if sinfo, err := util.Stat(p); err == nil {
			f.Mode = fmt.Sprintf("0%o", uint32(sinfo.Mode))
			f.IsDir = sinfo.IsDir
			f.IsLink = sinfo.IsLink
		} else if mop == manifest.Deleted && t.preStat != nil {
			f.Mode = fmt.Sprintf("0%o", uint32(t.preStat.Mode))
			f.IsDir = t.preStat.IsDir
			f.IsLink = t.preStat.IsLink
		}
		switch mop {
		case manifest.Created:
			if !f.IsDir && !f.IsLink {
				if h, _ := util.SHA256File(p); h != "" {
					f.SHA256 = h
				}
			} else if f.IsLink {
				if h, _ := util.SHA256File(p); h != "" {
					f.SHA256 = h
				}
			}
		case manifest.Modified:
			f.PreSHA256 = t.preSHA
			if h, _ := util.SHA256File(p); h != "" {
				f.PostSHA256 = h
			}
			// Metadata capture: always record owner + mode at install time
			// for a Modified file, so uninstall can revert chown/chgrp/chmod
			// even when they happen together (previously only chmod-only
			// was captured). Xattrs come along for the ride.
			if t.preStat != nil {
				f.PreMode = fmt.Sprintf("0%o", uint32(t.preStat.Mode))
				f.PreUID = t.preStat.UID
				f.PreGID = t.preStat.GID
				if len(t.preStat.Xattrs) > 0 {
					f.PreXattrs = t.preStat.Xattrs
				}
			}
			contentUnchanged := f.PreSHA256 != "" && f.PreSHA256 == f.PostSHA256
			if t.backupUnreliable && !contentUnchanged {
				// Pre-existing content changed but no usable pre-image
				// copy exists (oversized or unreadable); refuse to let
				// uninstall do a metadata-only restore silently.
				f.Backup = ""
				f.BackupUnreliable = true
			} else {
				f.Backup = t.backup
			}
			// With syscall-entry snapshotting the race is gone; we still
			// guard against the case where content ended up identical. But
			// chmod-only changes don't touch content, so skip the "no net
			// change" filter when the first op was chmod.
			if t.firstOp != opChmod &&
				contentUnchanged && !t.prescanned {
				continue
			}
		case manifest.Deleted:
			f.PreSHA256 = t.preSHA
			f.Backup = t.backup
		}
		result.Files = append(result.Files, f)
	}
	result.IoUringSeen = st.ioUringSeen
	result.EvadedChecks = append([]string(nil), st.evadedChecks...)
	if len(st.sideEffects) > 0 {
		result.SideEffects = map[string]int{}
		for k, v := range st.sideEffects {
			result.SideEffects[k] = v
		}
	}
	if len(st.sideEffectCalls) > 0 {
		result.SideEffectCalls = append([]manifest.SideEffectCall(nil), st.sideEffectCalls...)
	}
	if len(st.outboundConnects) > 0 {
		out := make([]manifest.OutboundConnect, 0, len(st.outboundConnects))
		for _, c := range st.outboundConnects {
			out = append(out, c)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Family != out[j].Family {
				return out[i].Family < out[j].Family
			}
			if out[i].Addr != out[j].Addr {
				return out[i].Addr < out[j].Addr
			}
			return out[i].Port < out[j].Port
		})
		result.OutboundConnects = out
	}
	if len(st.daemons) > 0 {
		result.SpawnedDaemons = append([]manifest.Daemon(nil), st.daemons...)
	}
	return result, nil
}

type state struct {
	rootPID        int
	rootExitStatus int

	// tracees keyed by pid. Each entry has its own cwd.
	mu          sync.Mutex
	tracees     map[int]*tracee
	byPath      map[string]*touched
	usedBackups map[string]int
	backupDir   string
	maxBackup   int64
	log         io.Writer

	// signals collected across the whole trace, surfaced in the manifest
	// so uninstall can warn the user that what fure recorded is less than
	// what actually happened.
	ioUringSeen      bool                                // installer set up an io_uring; fs ops via the ring are invisible
	evadedChecks     []string                            // paths like /proc/self/status the installer peeked at
	sideEffects      map[string]int                      // state-changing binaries invoked with call count
	sideEffectCalls  []manifest.SideEffectCall           // the same binaries, with argv recorded
	outboundConnects map[string]manifest.OutboundConnect // dedupe: "family|addr|port"
	daemons          []manifest.Daemon                   // tracees detached when the root exited
}

// maxBackupBytes mirrors tracker.maxBackupBytes; kept local to avoid a
// cycle. Returns 1 GiB by default; override with FURE_MAX_BACKUP_MB.
// Raised from 100 MiB in v0.4 — CoW reflinks make most backups free.
func maxBackupBytes() int64 {
	if v := os.Getenv("FURE_MAX_BACKUP_MB"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err == nil {
			return n * 1024 * 1024
		}
	}
	return 1024 * 1024 * 1024
}

var errAllDone = errors.New("ptracer: tracee tree exited")

// errRootLiveTracees means the root process exited while other tracees
// were still alive. The caller must detach them and mark tracking
// incomplete; waiting for them would hang installs that start daemons.
var errRootLiveTracees = errors.New("ptracer: root exited with live tracees")

// traceLoop runs the main ptrace wait loop. Returns errAllDone when all
// tracees have exited normally, or a real error.
func traceLoop(st *state) error {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		if err != nil {
			if err == syscall.ECHILD {
				return errAllDone
			}
			return err
		}
		st.mu.Lock()
		t, ok := st.tracees[pid]
		if !ok {
			// A new child we haven't seen yet — gets attached via TRACEFORK.
			// Its parent's cwd becomes its initial cwd (handled in event).
			t = &tracee{pid: pid}
			st.tracees[pid] = t
		}
		st.mu.Unlock()

		if ws.Exited() {
			isRoot := pid == st.rootPID
			if isRoot {
				st.rootExitStatus = ws.ExitStatus()
			}
			st.mu.Lock()
			delete(st.tracees, pid)
			remaining := len(st.tracees)
			st.mu.Unlock()
			if isRoot {
				if remaining > 0 {
					return errRootLiveTracees
				}
				return errAllDone
			}
			if remaining == 0 {
				return errAllDone
			}
			continue
		}
		if ws.Signaled() {
			isRoot := pid == st.rootPID
			if isRoot {
				st.rootExitStatus = 128 + int(ws.Signal())
			}
			st.mu.Lock()
			delete(st.tracees, pid)
			remaining := len(st.tracees)
			st.mu.Unlock()
			if isRoot {
				if remaining > 0 {
					return errRootLiveTracees
				}
				return errAllDone
			}
			if remaining == 0 {
				return errAllDone
			}
			continue
		}
		if !ws.Stopped() {
			// Unusual (continued, etc.) — just resume.
			_ = syscall.PtraceSyscall(pid, 0)
			continue
		}

		sig := ws.StopSignal()
		// Syscall-stop uses (SIGTRAP | 0x80) because of TRACESYSGOOD.
		if sig == syscall.SIGTRAP|0x80 {
			t.attached = true
			handleSyscallStop(st, t)
			_ = syscall.PtraceSyscall(pid, 0)
			continue
		}
		// Event stops: TRAP with event code in upper bits.
		if sig == syscall.SIGTRAP {
			t.attached = true
			event := ws.TrapCause()
			if event == syscall.PTRACE_EVENT_FORK ||
				event == syscall.PTRACE_EVENT_VFORK ||
				event == syscall.PTRACE_EVENT_CLONE {
				childPID, err := syscall.PtraceGetEventMsg(pid)
				if err == nil {
					st.mu.Lock()
					if _, ok := st.tracees[int(childPID)]; !ok {
						st.tracees[int(childPID)] = &tracee{pid: int(childPID)}
					}
					st.mu.Unlock()
				}
				_ = syscall.PtraceSyscall(pid, 0)
				continue
			}
			if event == syscall.PTRACE_EVENT_EXEC {
				// cwd survives exec.
				_ = syscall.PtraceSyscall(pid, 0)
				continue
			}
			// Plain SIGTRAP with no event: resume without forwarding sig.
			_ = syscall.PtraceSyscall(pid, 0)
			continue
		}
		// First stop of a freshly-attached tracee: the kernel delivers
		// a SIGSTOP (or sometimes a different signal) as the attach
		// handshake. Forwarding it would stop the tracee indefinitely
		// — swallow it with signal 0. The group-stop machinery still
		// works for later legitimate stops because `attached` is now
		// true.
		if !t.attached {
			t.attached = true
			_ = syscall.PtraceSyscall(pid, 0)
			continue
		}
		// A SIGSTOP on an already-attached tracee is usually a
		// group-stop initiated by the tracee itself (e.g. shell job
		// control). Forwarding it with 0 avoids re-stopping. Real
		// signals from outside still go through unchanged.
		if sig == syscall.SIGSTOP {
			_ = syscall.PtraceSyscall(pid, 0)
			continue
		}
		// Other signals (SIGCHLD etc.): pass through to the tracee.
		_ = syscall.PtraceSyscall(pid, int(sig))
	}
}

// handleSyscallStop is called for every syscall-stop (entry OR exit). We
// pair entry with exit by remembering the syscall number at entry and
// verifying it matches at exit — otherwise a mid-syscall signal (which
// can let the signal handler run its own syscalls before our original
// returns) would mis-pair the next entry as our exit.
func handleSyscallStop(st *state, t *tracee) {
	var r regs
	if err := syscall.PtraceGetRegs(t.pid, &r); err != nil {
		return
	}
	if t.pendingOp != "" || t.pendingOp2 != "" {
		if syscallNum(&r) == t.pendingSyscall {
			exitSyscall(st, t, &r)
			return
		}
		// Lost sync — drop the pending and treat this stop as a new entry.
		t.pendingPath, t.pendingOp = "", ""
		t.pendingPath2, t.pendingOp2 = "", ""
		t.pendingSyscall = 0
	}
	entrySyscall(st, t, &r)
}

func entrySyscall(st *state, t *tracee, r *regs) {
	num := syscallNum(r)
	switch num {
	case sysOpenat, sysOpen, sysOpenat2:
		var flags uint64
		var dirfd int64
		var pathArg int
		switch num {
		case sysOpenat:
			dirfd = int64(argAt(r, 0))
			pathArg = 1
			flags = argAt(r, 2)
		case sysOpen:
			dirfd = atFDCWD
			pathArg = 0
			flags = argAt(r, 1)
		case sysOpenat2:
			// int openat2(int dirfd, const char *path,
			//             struct open_how *how, size_t size);
			// open_how's first field is __u64 flags, so the first 8
			// bytes at how* are the flags we care about.
			dirfd = int64(argAt(r, 0))
			pathArg = 1
			flags = peekU64(t.pid, uintptr(argAt(r, 2)))
		}
		// Peek the path regardless of flags, so we can notice tracer-
		// evasion probes (/proc/self/status, /proc/<pid>/status). Those
		// are read-only — the install isn't modifying anything — but
		// are how an installer figures out it's being watched.
		rawPath := peekString(t.pid, uintptr(argAt(r, pathArg)))
		if isTracerProbe(rawPath) {
			noteEvasion(st, rawPath)
		}
		if !anyWriteFlag(flags) {
			return
		}
		path := util.ResolveSymlinks(resolveAt(t, dirfd, rawPath), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = classifyOpen(flags)
		snapshotIfNew(st, path)
	case sysIoUringSetup:
		// The installer is about to do I/O through a ring buffer we
		// can't see with ptrace. Record it; the install proceeds but the
		// manifest will warn that what we tracked may be incomplete.
		noteIoUring(st)
	case sysExecve, sysExecveat:
		var argvPtr uint64
		if num == sysExecveat {
			argvPtr = argAt(r, 2)
		} else {
			argvPtr = argAt(r, 1)
		}
		// Read the whole argv (bounded) so we can record the invocation
		// as it was actually called — "iptables -A INPUT -p tcp --dport
		// 6379 -j ACCEPT" is a different story than "iptables×1".
		argv := peekArgv(t.pid, uintptr(argvPtr))
		if len(argv) == 0 {
			return
		}
		if name := sideEffectBinary(argv[0]); name != "" {
			noteSideEffect(st, name)
			noteSideEffectCall(st, name, argv)
		}
	case sysConnect:
		// arg1: struct sockaddr *; arg2: socklen_t
		sa := uintptr(argAt(r, 1))
		slen := int(argAt(r, 2))
		if sa != 0 && slen >= 2 && slen <= 128 {
			if c := readSockaddr(t.pid, sa, slen); c.Family != "" {
				noteOutboundConnect(st, c)
			}
		}
	case sysCreat:
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opCreate
		snapshotIfNew(st, path)
	case sysMkdirat:
		path := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1)))), false)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opMkdir
		snapshotIfNew(st, path)
	case sysMkdir:
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), false)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opMkdir
		snapshotIfNew(st, path)
	case sysUnlinkat:
		path := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1)))), false)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opUnlink
		snapshotIfNew(st, path)
	case sysUnlink, sysRmdir:
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), false)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opUnlink
		snapshotIfNew(st, path)
	case sysRenameat, sysRenameat2:
		src := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1)))), false)
		dst := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 2)), peekString(t.pid, uintptr(argAt(r, 3)))), false)
		t.pendingPath = src
		t.pendingOp = opRenameSrc
		t.pendingPath2 = dst
		t.pendingOp2 = opRenameDst
		if src != "" {
			snapshotIfNew(st, src)
		}
		if dst != "" {
			snapshotIfNew(st, dst)
		}
	case sysRename:
		src := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), false)
		dst := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 1)))), false)
		t.pendingPath = src
		t.pendingOp = opRenameSrc
		t.pendingPath2 = dst
		t.pendingOp2 = opRenameDst
		if src != "" {
			snapshotIfNew(st, src)
		}
		if dst != "" {
			snapshotIfNew(st, dst)
		}
	case sysSymlinkat:
		dst := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 1)), peekString(t.pid, uintptr(argAt(r, 2)))), false)
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysSymlink:
		dst := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 1)))), false)
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysLinkat:
		dst := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 2)), peekString(t.pid, uintptr(argAt(r, 3)))), false)
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysLink:
		dst := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 1)))), false)
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysChmod:
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysFchmodat, sysFchmodat2:
		// fchmodat(dfd, path, mode) and fchmodat2(dfd, path, mode, flags).
		// fchmodat follows symlinks; fchmodat2 honors AT_SYMLINK_NOFOLLOW.
		follow := true
		if num == sysFchmodat2 && argAt(r, 3)&0x100 != 0 {
			follow = false
		}
		path := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1)))), follow)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysFchmod:
		// int fchmod(int fd, mode_t mode) — resolve fd via /proc.
		path := util.ResolveSymlinks(readFdPath(t.pid, int(argAt(r, 0))), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysChown, sysLchown:
		follow := num == sysChown
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), follow)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysFchown:
		path := util.ResolveSymlinks(readFdPath(t.pid, int(argAt(r, 0))), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysFchownat:
		follow := argAt(r, 4)&0x100 == 0
		path := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1)))), follow)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysSetxattr, sysLsetxattr, sysRemxattr, sysLremxattr:
		follow := num == sysSetxattr || num == sysRemxattr
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), follow)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysFsetxattr, sysFremxattr:
		path := util.ResolveSymlinks(readFdPath(t.pid, int(argAt(r, 0))), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysTruncate:
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opTrunc
		snapshotIfNew(st, path)
	case sysFtruncate:
		// int ftruncate(int fd, off_t length) — fd → path via /proc.
		path := util.ResolveSymlinks(readFdPath(t.pid, int(argAt(r, 0))), true)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opTrunc
		snapshotIfNew(st, path)
	case sysMknod:
		// int mknod(const char *path, mode_t mode, dev_t dev).
		// Creates a regular file, pipe, or device node.
		path := util.ResolveSymlinks(resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0)))), false)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opCreate
		snapshotIfNew(st, path)
	case sysMknodat:
		path := util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1)))), false)
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opCreate
		snapshotIfNew(st, path)
	case sysUtimensat:
		// int utimensat(int dirfd, const char *path, const struct
		//               timespec times[2], int flags).
		// With path == NULL this operates on dirfd — then it's a
		// pure fd-based op; resolve via /proc.
		rawPath := peekString(t.pid, uintptr(argAt(r, 1)))
		var path string
		if rawPath == "" {
			path = util.ResolveSymlinks(readFdPath(t.pid, int(argAt(r, 0))), true)
		} else {
			follow := argAt(r, 3)&0x100 == 0
			path = util.ResolveSymlinks(resolveAt(t, int64(argAt(r, 0)), rawPath), follow)
		}
		if path == "" {
			return
		}
		t.pendingPath = path
		// Treat as a chmod-ish metadata-only change. It's not a
		// content modification, but it IS a change installers
		// legitimately perform (touch, cp -p) that should be
		// reflected in the manifest.
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	default:
		return // unhandled; not a file-affecting syscall we care about
	}
	// We're pending an exit; remember the syscall number for pairing.
	t.pendingSyscall = num
}

func exitSyscall(st *state, t *tracee, r *regs) {
	success := returnVal(r) >= 0
	if success {
		if t.pendingPath != "" && t.pendingOp != "" {
			record(st, t.pendingPath, t.pendingOp)
		}
		if t.pendingPath2 != "" && t.pendingOp2 != "" {
			record(st, t.pendingPath2, t.pendingOp2)
		}
		if t.pendingOp == opRenameSrc && t.pendingOp2 == opRenameDst &&
			t.pendingPath != "" && t.pendingPath2 != "" {
			// Renaming a directory created during the install (extract
			// to a temp dir, then mv into place) would otherwise strand
			// every tracked child under the now-deleted old path.
			// Re-key created entries so uninstall sees the final tree.
			if fi, err := os.Lstat(t.pendingPath2); err == nil && fi.IsDir() {
				remapRenamedDir(st, t.pendingPath, t.pendingPath2)
			}
		}
	}
	t.pendingPath, t.pendingOp = "", ""
	t.pendingPath2, t.pendingOp2 = "", ""
	t.pendingSyscall = 0
}

// remapRenamedDir moves entries for install-created paths under src to the
// corresponding paths under dst after a successful directory rename. Only
// paths that did not exist before the install are moved: their pre-image
// is "absent", so recording them at the final location is safe. Existing
// paths at dst keep their own entry so pre-image backups stay attached to
// the right path.
func remapRenamedDir(st *state, src, dst string) {
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)
	if src == dst {
		return
	}
	prefix := src + string(os.PathSeparator)
	type move struct {
		old, new string
		t        *touched
	}
	var moves []move
	for p, t := range st.byPath {
		if p == src || t.preExists || t.firstOp == "" {
			continue
		}
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		np := dst + strings.TrimPrefix(p, src)
		if _, exists := st.byPath[np]; exists {
			continue
		}
		moves = append(moves, move{p, np, t})
	}
	if srcT, ok := st.byPath[src]; ok && !srcT.preExists && srcT.firstOp != "" {
		if dstT, exists := st.byPath[dst]; !exists || !dstT.preExists {
			moves = append(moves, move{src, dst, srcT})
		}
	}
	for _, m := range moves {
		delete(st.byPath, m.old)
		st.byPath[m.new] = m.t
	}
}

// record is called at syscall exit for a successful syscall. By then the
// syscall body has executed. But the pre-image was captured at ENTRY via
// snapshotIfNew, before the body ran.
func record(st *state, path string, o op) {
	if paths.IsBlacklisted(path) {
		return
	}
	t := st.byPath[path]
	if t == nil {
		return
	}
	if t.firstOp == "" {
		t.firstOp = o
	}
}

// snapshotIfNew is called at syscall-entry for a path we're about to let
// the kernel modify. If we've never seen the path we stat it, hash it, and
// copy it to the backup dir — all BEFORE the syscall body runs, so there's
// no race with the modification.
func snapshotIfNew(st *state, path string) {
	if paths.IsBlacklisted(path) {
		return
	}
	t, ok := st.byPath[path]
	if ok && (t.snapshotDone || t.prescanned) {
		return
	}
	if !ok {
		t = &touched{}
		st.byPath[path] = t
	}
	t.snapshotDone = true
	st2, err := util.Stat(path)
	if err != nil {
		return
	}
	t.preExists = true
	t.preStat = st2
	if st2.IsDir || st2.IsLink {
		return
	}
	if h, _ := util.SHA256File(path); h != "" {
		t.preSHA = h
	}
	if st.maxBackup > 0 && st2.Size > st.maxBackup {
		t.backupUnreliable = true
		return
	}
	name := uniqueBackupName(path, st.usedBackups)
	dst := filepath.Join(st.backupDir, name)
	if err := copyFile(path, dst); err == nil {
		t.backup = name
	} else {
		// Pre-image bytes are unavailable; mark the entry so the
		// uninstaller won't mistake a metadata-only revert for a
		// content restore.
		t.backupUnreliable = true
	}
}

// peekU64 reads an 8-byte little-endian value from the tracee at addr.
// Used for openat2's open_how.flags (first field of the struct).
func peekU64(pid int, addr uintptr) uint64 {
	if addr == 0 {
		return 0
	}
	word := make([]byte, 8)
	if n, err := syscall.PtracePeekData(pid, addr, word); err != nil || n < 8 {
		return 0
	}
	// amd64 is little-endian.
	return uint64(word[0]) |
		uint64(word[1])<<8 |
		uint64(word[2])<<16 |
		uint64(word[3])<<24 |
		uint64(word[4])<<32 |
		uint64(word[5])<<40 |
		uint64(word[6])<<48 |
		uint64(word[7])<<56
}

// readFdPath resolves a tracee's fd to its backing path via
// /proc/<pid>/fd/<fd>. Used for fd-based syscalls (fchmod, ftruncate)
// where the user-visible argument is a number, not a path. Returns ""
// for anything that doesn't resolve to a filesystem path (sockets,
// pipes, deleted files whose symlink contains " (deleted)").
func readFdPath(pid, fd int) string {
	if fd < 0 {
		return ""
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if err != nil {
		return ""
	}
	// /proc/.../fd uses [...] for anon and pipe:/socket:/anon_inode:
	// prefixes for kernel-side things we can't own.
	if strings.HasPrefix(link, "pipe:") ||
		strings.HasPrefix(link, "socket:") ||
		strings.HasPrefix(link, "anon_inode:") ||
		strings.HasPrefix(link, "[") {
		return ""
	}
	// Deleted but still-open files show up as "<path> (deleted)".
	if i := strings.LastIndex(link, " (deleted)"); i > 0 {
		link = link[:i]
	}
	if !strings.HasPrefix(link, "/") {
		return ""
	}
	return link
}

// peekString reads a NUL-terminated string from the tracee at addr, up to
// 4096 bytes (PATH_MAX-ish).
func peekString(pid int, addr uintptr) string {
	if addr == 0 {
		return ""
	}
	var buf []byte
	for i := 0; i < 4096; i += 8 {
		word := make([]byte, 8)
		n, err := syscall.PtracePeekData(pid, addr+uintptr(i), word)
		if err != nil || n == 0 {
			break
		}
		for _, b := range word[:n] {
			if b == 0 {
				return string(buf)
			}
			buf = append(buf, b)
		}
	}
	return string(buf)
}

// cwdOf reads the tracee's current cwd straight from the kernel. This is
// always correct — including for threads that share cwd via CLONE_FS —
// because the tracee is paused in syscall-stop when we call this.
func cwdOf(pid int) string {
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid)); err == nil {
		return link
	}
	return "/"
}

func resolveAbs(t *tracee, path string) string {
	if path == "" {
		return ""
	}
	if strings.HasPrefix(path, "/") {
		return filepath.Clean(path)
	}
	return filepath.Clean(filepath.Join(cwdOf(t.pid), path))
}

func resolveAt(t *tracee, dirfd int64, path string) string {
	if path == "" {
		return ""
	}
	if strings.HasPrefix(path, "/") {
		return filepath.Clean(path)
	}
	if dirfd == atFDCWD {
		return filepath.Clean(filepath.Join(cwdOf(t.pid), path))
	}
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", t.pid, dirfd)); err == nil {
		return filepath.Clean(filepath.Join(link, path))
	}
	return filepath.Clean(filepath.Join(cwdOf(t.pid), path))
}

func anyWriteFlag(flags uint64) bool {
	const (
		O_WRONLY = 0x1
		O_RDWR   = 0x2
		O_CREAT  = 0o100
		O_TRUNC  = 0o1000
		O_APPEND = 0o2000
	)
	return flags&(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND) != 0
}

func classifyOpen(flags uint64) op {
	const (
		O_CREAT = 0o100
		O_TRUNC = 0o1000
	)
	hasCreat := flags&O_CREAT != 0
	hasTrunc := flags&O_TRUNC != 0
	switch {
	case hasCreat && hasTrunc:
		return opCreateTrunc
	case hasCreat:
		return opCreateAppend
	default:
		return opWrite
	}
}

// classify maps the touched record to a manifest op. Same rules as the
// strace-based tracker but keyed on our local op type.
func classify(t *touched, postExists bool) (manifest.FileOp, bool) {
	switch t.firstOp {
	case opCreateTrunc, opCreate, opMkdir, opLinkDst, opRenameDst:
		// Opening an existing file with a creation-like op modifies it,
		// not creates it. This must key on preExists, not a non-empty
		// pre-image hash: empty files and symlinks have no content hash,
		// and misclassifying them as CREATED makes uninstall delete them.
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
	case opCreateAppend:
		// Same rule: if the path existed at all before the install, even
		// as an empty file, it is MODIFIED. Treating an empty existing
		// file as CREATED makes uninstall delete it instead of restoring
		// the zero-byte pre-image (and its mode/owner/xattrs).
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
	case opWrite, opTrunc, opChmod:
		if !postExists {
			return manifest.Deleted, true
		}
		return manifest.Modified, true
	case opUnlink, opRenameSrc:
		if postExists {
			return manifest.Modified, true
		}
		if !t.preExists {
			return "", false
		}
		return manifest.Deleted, true
	}
	return "", false
}

const sha256Empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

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

func copyFile(src, dst string) error {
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

// peekArgv reads argv from a tracee at argvPtr (a char **), returning at
// most 16 strings each at most 256 bytes. The caps are deliberate — an
// installer with a pathological argv shouldn't be able to make us slurp
// unbounded memory. Returns nil on any error (tracee memory not readable,
// null argv).
func peekArgv(pid int, argvPtr uintptr) []string {
	if argvPtr == 0 {
		return nil
	}
	const maxArgs, maxArgLen = 16, 256
	var out []string
	for i := 0; i < maxArgs; i++ {
		word := make([]byte, 8)
		n, err := syscall.PtracePeekData(pid, argvPtr+uintptr(i*8), word)
		if err != nil || n < 8 {
			break
		}
		var ptr uintptr
		for j := 7; j >= 0; j-- {
			ptr = (ptr << 8) | uintptr(word[j])
		}
		if ptr == 0 {
			break // NULL terminator
		}
		s := peekStringN(pid, ptr, maxArgLen)
		out = append(out, s)
	}
	return out
}

// peekStringN reads a NUL-terminated string from the tracee at addr, up
// to n bytes. Caller of peekArgv uses this to cap each argv element.
func peekStringN(pid int, addr uintptr, n int) string {
	if addr == 0 || n <= 0 {
		return ""
	}
	var buf []byte
	for i := 0; i < n; i += 8 {
		word := make([]byte, 8)
		m, err := syscall.PtracePeekData(pid, addr+uintptr(i), word)
		if err != nil || m == 0 {
			break
		}
		for _, b := range word[:m] {
			if b == 0 || len(buf) >= n {
				return string(buf)
			}
			buf = append(buf, b)
		}
	}
	return string(buf)
}

// readSockaddr reads a struct sockaddr from the tracee and turns it into
// a manifest.OutboundConnect. Supports AF_INET (2), AF_INET6 (10), and
// AF_UNIX (1). Returns a zero-value connect on anything else or on a
// malformed read.
func readSockaddr(pid int, addr uintptr, length int) manifest.OutboundConnect {
	if length > 128 {
		length = 128
	}
	buf := make([]byte, length)
	// Chunked 8-byte reads so a short address doesn't straddle a page.
	for i := 0; i < length; i += 8 {
		word := make([]byte, 8)
		m, err := syscall.PtracePeekData(pid, addr+uintptr(i), word)
		if err != nil || m == 0 {
			return manifest.OutboundConnect{}
		}
		copy(buf[i:], word[:m])
	}
	if len(buf) < 2 {
		return manifest.OutboundConnect{}
	}
	// sa_family_t is 16-bit on Linux; little-endian on amd64.
	fam := uint16(buf[0]) | uint16(buf[1])<<8
	switch fam {
	case 2: // AF_INET
		if len(buf) < 8 {
			return manifest.OutboundConnect{}
		}
		port := int(buf[2])<<8 | int(buf[3]) // big-endian in the wire
		ip := fmt.Sprintf("%d.%d.%d.%d", buf[4], buf[5], buf[6], buf[7])
		return manifest.OutboundConnect{
			Family: "inet", Addr: ip, Port: port,
			DNS: port == 53 || port == 853,
		}
	case 10: // AF_INET6
		if len(buf) < 28 {
			return manifest.OutboundConnect{}
		}
		port := int(buf[2])<<8 | int(buf[3])
		ip := buf[8:24]
		// Compact canonical form; full would be fine but busy.
		addrStr := net6String(ip)
		return manifest.OutboundConnect{
			Family: "inet6", Addr: addrStr, Port: port,
			DNS: port == 53 || port == 853,
		}
	case 1: // AF_UNIX
		if len(buf) < 3 {
			return manifest.OutboundConnect{}
		}
		raw := buf[2:]
		// Trim NULs. abstract-socket paths start with a NUL; show "@name".
		if len(raw) > 0 && raw[0] == 0 {
			rest := raw[1:]
			if i := strings.IndexByte(string(rest), 0); i >= 0 {
				rest = rest[:i]
			}
			return manifest.OutboundConnect{Family: "unix", Addr: "@" + string(rest)}
		}
		if i := strings.IndexByte(string(raw), 0); i >= 0 {
			raw = raw[:i]
		}
		return manifest.OutboundConnect{Family: "unix", Addr: string(raw)}
	}
	return manifest.OutboundConnect{}
}

// net6String formats a 16-byte IPv6 address as colon-separated groups.
// No ::-compression — the output is a stable, easy-to-grep form.
func net6String(ip []byte) string {
	if len(ip) < 16 {
		return ""
	}
	parts := make([]string, 8)
	for i := 0; i < 8; i++ {
		parts[i] = fmt.Sprintf("%x", uint16(ip[i*2])<<8|uint16(ip[i*2+1]))
	}
	return strings.Join(parts, ":")
}

// isTracerProbe matches paths an installer reads to detect ptrace.
func isTracerProbe(p string) bool {
	if p == "/proc/self/status" {
		return true
	}
	if !strings.HasPrefix(p, "/proc/") || !strings.HasSuffix(p, "/status") {
		return false
	}
	mid := p[len("/proc/") : len(p)-len("/status")]
	// numeric pid?
	if mid == "" {
		return false
	}
	for _, c := range mid {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// sideEffectBinary returns the canonical name of a known state-changing
// binary if argv0 matches, otherwise "". We match on basename so
// /sbin/modprobe and /usr/sbin/modprobe both count.
func sideEffectBinary(argv0 string) string {
	// argv0 may be a plain basename (PATH lookup) or a full path.
	base := argv0
	if i := strings.LastIndexByte(argv0, '/'); i >= 0 {
		base = argv0[i+1:]
	}
	switch base {
	case "modprobe", "insmod", "rmmod",
		"iptables", "ip6tables", "nft", "ufw", "firewall-cmd",
		"useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel",
		"gsettings", "dconf",
		"systemctl",
		"sysctl",
		"chcon", "semanage", "setsebool",
		"update-alternatives":
		return base
	}
	return ""
}

func noteIoUring(st *state) {
	st.mu.Lock()
	st.ioUringSeen = true
	st.mu.Unlock()
}

// recordDaemon captures a tracee's identity (pid, comm, cmdline, kernel
// start time) before it is detached. Deduped by pid+start time. Reading
// /proc works while the tracee is stopped or running; StartTime is the
// field that lets `fure show` distinguish it from a later PID reuse.
func recordDaemon(st *state, pid int) {
	start := util.ProcStartTime(pid)
	if start == 0 {
		return // already gone
	}
	d := manifest.Daemon{
		PID:       pid,
		StartTime: start,
		Comm:      util.ProcComm(pid),
		Cmdline:   util.ProcCmdline(pid),
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, existing := range st.daemons {
		if existing.PID == d.PID && existing.StartTime == d.StartTime {
			return
		}
	}
	st.daemons = append(st.daemons, d)
}

// detachLiveTracees is called after the root exits while descendants are
// still in st.tracees. It stops each remaining tracee, records it as a
// spawned process, and PTRACE_DETACHes it so it keeps running normally.
// The transport SIGSTOP is suppressed (never delivered), and a trailing
// SIGCONT releases tracees that entered group-stop. Any new child
// reported by a fork event is added to the set and handled on a later
// pass.
//
// Errors are best-effort: if a tracee vanished (ESRCH), it is simply
// removed. If detach fails for another reason, leaving the tracee
// attached until fure exits is still safe: the kernel detaches tracees
// when the tracer exits, and we do not set PTRACE_O_EXITKILL.
func detachLiveTracees(st *state) {
	const waitAll = 0x40000000 // __WALL
	detached := map[int]bool{}
	sentStop := map[int]bool{}

	for {
		st.mu.Lock()
		pids := make([]int, 0, len(st.tracees))
		for pid := range st.tracees {
			pids = append(pids, pid)
		}
		st.mu.Unlock()
		if len(pids) == 0 {
			return
		}
		// Ask every still-attached tracee to stop. The SIGSTOP is only a
		// transport: it must be suppressed before detaching, otherwise it
		// stays pending and re-stops the process after PTRACE_DETACH (the
		// "daemon left in T state" regression).
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGSTOP)
			sentStop[pid] = true
		}

		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, waitAll, nil)
			if err != nil {
				if err == syscall.EINTR {
					continue
				}
				if err == syscall.ECHILD {
					return
				}
				return
			}
			if ws.Exited() || ws.Signaled() {
				st.mu.Lock()
				delete(st.tracees, pid)
				st.mu.Unlock()
				break
			}
			if !ws.Stopped() {
				continue
			}
			// A fork/clone event may name a child not yet in our map.
			if ws.StopSignal() == syscall.SIGTRAP {
				switch ws.TrapCause() {
				case syscall.PTRACE_EVENT_FORK, syscall.PTRACE_EVENT_VFORK, syscall.PTRACE_EVENT_CLONE:
					if child, e := syscall.PtraceGetEventMsg(pid); e == nil {
						cp := int(child)
						if !detached[cp] {
							st.mu.Lock()
							if _, ok := st.tracees[cp]; !ok {
								st.tracees[cp] = &tracee{pid: cp}
							}
							st.mu.Unlock()
							_ = syscall.Kill(cp, syscall.SIGSTOP)
							sentStop[cp] = true
						}
					}
				}
			}
			// If we sent this tracee a SIGSTOP but the stop we caught is
			// not that SIGSTOP (it was already sitting in a syscall or
			// event stop), detaching now would leave the SIGSTOP pending.
			// Resume it with SIGSTOP injected so the next stop is the
			// signal-delivery/group stop; passing 0 to PTRACE_DETACH then
			// consumes that signal. A SIGSTOP stop here can be detached
			// directly.
			if sentStop[pid] && ws.StopSignal() != syscall.SIGSTOP {
				_ = syscall.PtraceSyscall(pid, int(syscall.SIGSTOP))
				break
			}
			recordDaemon(st, pid)
			_ = syscall.PtraceDetach(pid)
			// PTRACE_DETACH restarts a tracee that was in a syscall or
			// signal stop, but a tracee that entered a job-control
			// group-stop because of the transport SIGSTOP can remain in
			// state T after the tracer lets go. SIGCONT releases it.
			_ = syscall.Kill(pid, syscall.SIGCONT)
			detached[pid] = true
			delete(sentStop, pid)
			st.mu.Lock()
			delete(st.tracees, pid)
			st.mu.Unlock()
			break
		}
	}
}

func noteEvasion(st *state, path string) {
	st.mu.Lock()
	// Dedupe — an installer typically reads /proc/self/status once per
	// child process; we don't want a hundred entries for one check.
	for _, p := range st.evadedChecks {
		if p == path {
			st.mu.Unlock()
			return
		}
	}
	st.evadedChecks = append(st.evadedChecks, path)
	st.mu.Unlock()
}

func noteSideEffect(st *state, name string) {
	st.mu.Lock()
	if st.sideEffects == nil {
		st.sideEffects = map[string]int{}
	}
	st.sideEffects[name]++
	st.mu.Unlock()
}

// noteSideEffectCall records (name, argv) as one row of the detailed call
// log. We keep up to 64 calls in total to avoid runaway memory from an
// install that fires iptables in a hot loop.
func noteSideEffectCall(st *state, name string, argv []string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.sideEffectCalls) >= 64 {
		return
	}
	// Copy argv so we're not holding onto the caller's slice.
	a := make([]string, len(argv))
	copy(a, argv)
	st.sideEffectCalls = append(st.sideEffectCalls, manifest.SideEffectCall{
		Name: name, Argv: a,
	})
}

// noteOutboundConnect records a connect(2) destination, deduped by
// (family, addr, port). Holds up to 128 unique dests.
func noteOutboundConnect(st *state, c manifest.OutboundConnect) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.outboundConnects == nil {
		st.outboundConnects = map[string]manifest.OutboundConnect{}
	}
	if len(st.outboundConnects) >= 128 {
		return
	}
	key := fmt.Sprintf("%s|%s|%d", c.Family, c.Addr, c.Port)
	if _, ok := st.outboundConnects[key]; !ok {
		st.outboundConnects[key] = c
	}
}
