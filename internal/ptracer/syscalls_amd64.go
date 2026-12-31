// x86_64 Linux syscall numbers we care about.
// From include/uapi/asm/unistd_64.h (kernel) and arch/x86/entry/syscalls/syscall_64.tbl.

//go:build linux && amd64

package ptracer

const (
	sysOpen      = 2
	sysStat      = 4
	sysRename    = 82
	sysMkdir     = 83
	sysRmdir     = 84
	sysCreat     = 85
	sysLink      = 86
	sysUnlink    = 87
	sysSymlink   = 88
	sysChmod     = 90
	sysFchmod    = 91
	sysChown     = 92
	sysTruncate  = 76
	sysFtruncate = 77
	sysMknod     = 133
	sysChdir     = 80
	sysFchdir    = 81
	sysUtimensat = 280
	sysOpenat    = 257
	sysOpenat2   = 437
	sysMkdirat   = 258
	sysMknodat   = 259
	sysUnlinkat  = 263
	sysRenameat  = 264
	sysLinkat    = 265
	sysSymlinkat = 266
	sysFchmodat  = 268
	sysFchmodat2 = 452
	sysRenameat2 = 316
	sysExecve    = 59
	sysExecveat  = 322
	sysClone     = 56
	sysClone3    = 435
	sysFork      = 57
	sysVfork     = 58
	sysExit      = 60
	sysExitGroup = 231

	// setsid is the signal that a tracee is detaching into a new
	// session — the install just spawned a daemon. We PTRACE_DETACH
	// at setsid entry so the daemon's lifetime no longer blocks the
	// install, and record it in Result.SpawnedDaemons.
	sysSetsid = 112

	// Detection-only. We can't intercept io_uring writes (the ring buffer
	// bypasses per-op syscalls), but we can notice when a tracee opens one
	// and warn the manifest is incomplete for that process.
	sysIoUringSetup = 425
	sysIoUringEnter = 426

	// sysConnect — we don't intercept it, but recording the destination
	// gives the user visibility into what the install reached out to
	// (package mirrors, telemetry, DNS, …).
	sysConnect = 42

	atFDCWD = -100
)

// argAt returns the n-th syscall arg from a PtraceRegs snapshot captured at
// syscall-entry. x86_64 System V ABI (syscall version):
//   rdi, rsi, rdx, r10, r8, r9
func argAt(r *regs, n int) uint64 {
	switch n {
	case 0:
		return r.Rdi
	case 1:
		return r.Rsi
	case 2:
		return r.Rdx
	case 3:
		return r.R10
	case 4:
		return r.R8
	case 5:
		return r.R9
	}
	return 0
}
