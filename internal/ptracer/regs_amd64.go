//go:build linux && amd64

package ptracer

import "syscall"

// regs is an alias for syscall.PtraceRegs on x86_64. On other arches we'd
// define a shim that maps the common fields we read.
type regs = syscall.PtraceRegs

func syscallNum(r *regs) uint64 { return r.Orig_rax }
func returnVal(r *regs) int64   { return int64(r.Rax) }
