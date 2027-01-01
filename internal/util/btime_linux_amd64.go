//go:build linux && amd64

package util

import (
	"encoding/binary"
	"syscall"
	"time"
	"unsafe"
)

const (
	sysStatx          = 332
	statxBtime        = 0x800
	atSymlinkNofollow = 0x100
)

// FileBirthTime returns the file's creation (birth) time when the
// filesystem and kernel expose it through statx(2). ok is false on older
// kernels, filesystems that don't record btime, or any statx error.
//
// This is used only by the strace fallback, whose events arrive after the
// syscall has run: for an O_CREAT open, comparing btime against the
// install start time is the only way to tell a file the install just
// created from a pre-existing empty file that was opened for append.
func FileBirthTime(path string) (time.Time, bool) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return time.Time{}, false
	}
	// struct statx is 256 bytes. We only need stx_mask (offset 0) and
	// stx_btime (offset 80: __s64 tv_sec, __u32 tv_nsec).
	var buf [256]byte
	_, _, errno := syscall.Syscall6(
		sysStatx,
		^uintptr(99), // AT_FDCWD (-100)
		uintptr(unsafe.Pointer(p)),
		atSymlinkNofollow, // match util.Stat's Lstat semantics
		statxBtime,
		uintptr(unsafe.Pointer(&buf[0])),
		0,
	)
	if errno != 0 {
		return time.Time{}, false
	}
	if binary.LittleEndian.Uint32(buf[0:4])&statxBtime == 0 {
		return time.Time{}, false
	}
	sec := int64(binary.LittleEndian.Uint64(buf[80:88]))
	nsec := int64(binary.LittleEndian.Uint32(buf[88:92]))
	if sec == 0 && nsec == 0 {
		return time.Time{}, false
	}
	return time.Unix(sec, nsec), true
}
