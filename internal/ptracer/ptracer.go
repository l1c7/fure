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
	Exists bool
	SHA256 string
	Mode   string
	IsDir  bool
	IsLink bool
	Backup string
}

type Result struct {
	Files     []manifest.File
	BackupDir string
	ExitErr   error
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
	snapshotDone bool
	prescanned   bool
	firstOp      op
}

type tracee struct {
	pid int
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
		tracees:     map[int]*tracee{rootPID: {pid: rootPID}},
		byPath:      map[string]*touched{},
		usedBackups: map[string]int{},
		backupDir:   backupDir,
		maxBackup:   maxBackupBytes(),
		log:         logW,
	}
	// Seed prescan.
	for p, pe := range opts.Prescan {
		t := &touched{prescanned: true}
		if pe.Exists {
			t.preExists = true
			t.preSHA = pe.SHA256
			t.backup = pe.Backup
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

	// Install timeout AND outer-process SIGINT both land as a SIGKILL to
	// the install's process group. The tracer loop sees ECHILD and
	// returns normally, so our defers still run.
	var timedOut, interrupted bool
	pgid := rootPID
	if opts.Timeout > 0 {
		timer := time.AfterFunc(opts.Timeout, func() {
			timedOut = true
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		})
		defer timer.Stop()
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

	exitErr := traceLoop(st)

	// Wait for the top-level exec.Cmd bookkeeping. The exit status we care
	// about is the root's.
	_ = cmd.Wait()

	result := &Result{BackupDir: backupDir}
	switch {
	case timedOut:
		result.ExitErr = fmt.Errorf("install timed out after %s", opts.Timeout)
	case interrupted:
		result.ExitErr = errors.New("install interrupted")
	case exitErr != nil && !errors.Is(exitErr, errAllDone):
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
			if t.firstOp == opChmod && t.preStat != nil {
				f.PreMode = fmt.Sprintf("0%o", uint32(t.preStat.Mode))
			}
			f.Backup = t.backup
			// With syscall-entry snapshotting the race is gone; we still
			// guard against the case where content ended up identical. But
			// chmod-only changes don't touch content, so skip the "no net
			// change" filter when the first op was chmod.
			if t.firstOp != opChmod &&
				f.PreSHA256 != "" && f.PreSHA256 == f.PostSHA256 && !t.prescanned {
				continue
			}
		case manifest.Deleted:
			f.PreSHA256 = t.preSHA
			f.Backup = t.backup
		}
		result.Files = append(result.Files, f)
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
}

// maxBackupBytes mirrors tracker.maxBackupBytes; kept local to avoid a
// cycle. Returns 100 MiB by default; override with FURE_MAX_BACKUP_MB.
func maxBackupBytes() int64 {
	if v := os.Getenv("FURE_MAX_BACKUP_MB"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err == nil {
			return n * 1024 * 1024
		}
	}
	return 100 * 1024 * 1024
}

var errAllDone = errors.New("ptracer: tracee tree exited")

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
		t, ok := st.tracees[pid]
		if !ok {
			// A new child we haven't seen yet — gets attached via TRACEFORK.
			// Its parent's cwd becomes its initial cwd (handled in event).
			t = &tracee{pid: pid}
			st.tracees[pid] = t
		}

		if ws.Exited() {
			if pid == st.rootPID {
				st.rootExitStatus = ws.ExitStatus()
			}
			delete(st.tracees, pid)
			if len(st.tracees) == 0 {
				return errAllDone
			}
			continue
		}
		if ws.Signaled() {
			delete(st.tracees, pid)
			if pid == st.rootPID {
				st.rootExitStatus = 128 + int(ws.Signal())
			}
			if len(st.tracees) == 0 {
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
			handleSyscallStop(st, t)
			_ = syscall.PtraceSyscall(pid, 0)
			continue
		}
		// Event stops: TRAP with event code in upper bits.
		if sig == syscall.SIGTRAP {
			event := ws.TrapCause()
			if event == syscall.PTRACE_EVENT_FORK ||
				event == syscall.PTRACE_EVENT_VFORK ||
				event == syscall.PTRACE_EVENT_CLONE {
				childPID, err := syscall.PtraceGetEventMsg(pid)
				if err == nil {
					if _, ok := st.tracees[int(childPID)]; !ok {
						st.tracees[int(childPID)] = &tracee{pid: int(childPID)}
					}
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
	case sysOpenat, sysOpen:
		var flags uint64
		var dirfd int64
		var pathArg int
		if num == sysOpenat {
			dirfd = int64(argAt(r, 0))
			pathArg = 1
			flags = argAt(r, 2)
		} else {
			dirfd = atFDCWD
			pathArg = 0
			flags = argAt(r, 1)
		}
		if !anyWriteFlag(flags) {
			return
		}
		path := resolveAt(t, dirfd, peekString(t.pid, uintptr(argAt(r, pathArg))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = classifyOpen(flags)
		snapshotIfNew(st, path)
	case sysCreat:
		path := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opCreate
		snapshotIfNew(st, path)
	case sysMkdirat:
		path := resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opMkdir
		snapshotIfNew(st, path)
	case sysMkdir:
		path := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opMkdir
		snapshotIfNew(st, path)
	case sysUnlinkat:
		path := resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opUnlink
		snapshotIfNew(st, path)
	case sysUnlink, sysRmdir:
		path := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opUnlink
		snapshotIfNew(st, path)
	case sysRenameat, sysRenameat2:
		src := resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1))))
		dst := resolveAt(t, int64(argAt(r, 2)), peekString(t.pid, uintptr(argAt(r, 3))))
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
		src := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0))))
		dst := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 1))))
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
		dst := resolveAt(t, int64(argAt(r, 1)), peekString(t.pid, uintptr(argAt(r, 2))))
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysSymlink:
		dst := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 1))))
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysLinkat:
		dst := resolveAt(t, int64(argAt(r, 2)), peekString(t.pid, uintptr(argAt(r, 3))))
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysLink:
		dst := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 1))))
		if dst == "" {
			return
		}
		t.pendingPath = dst
		t.pendingOp = opLinkDst
		snapshotIfNew(st, dst)
	case sysChmod:
		path := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysFchmodat:
		path := resolveAt(t, int64(argAt(r, 0)), peekString(t.pid, uintptr(argAt(r, 1))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opChmod
		snapshotIfNew(st, path)
	case sysTruncate:
		path := resolveAbs(t, peekString(t.pid, uintptr(argAt(r, 0))))
		if path == "" {
			return
		}
		t.pendingPath = path
		t.pendingOp = opTrunc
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
	}
	t.pendingPath, t.pendingOp = "", ""
	t.pendingPath2, t.pendingOp2 = "", ""
	t.pendingSyscall = 0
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
		return
	}
	name := uniqueBackupName(path, st.usedBackups)
	dst := filepath.Join(st.backupDir, name)
	if err := copyFile(path, dst); err == nil {
		t.backup = name
	}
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
		// Truncating-open on an existing file is a Modify, not a Create;
		// otherwise `echo x > ~/.zshrc` would be classified as CREATED
		// and uninstall would delete the user's shell config.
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
	case opCreateAppend:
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
