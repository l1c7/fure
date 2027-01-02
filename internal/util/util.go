package util

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// MaxScriptBytes caps the size of a fetched install script. It is a disk
// and memory DoS guard, not a functional limit — 64 MiB is far beyond any
// real curl|bash installer.
const MaxScriptBytes int64 = 64 << 20

// UnixMode returns an os.FileMode's permission and special bits in
// traditional Unix octal layout (04000 setuid, 02000 setgid, 01000
// sticky) so it round-trips through the manifest's octal mode strings.
func UnixMode(m os.FileMode) os.FileMode {
	out := m.Perm()
	if m&os.ModeSetuid != 0 {
		out |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		out |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		out |= 0o1000
	}
	return out
}

// FileModeFromUnix converts traditional Unix permission/special bits
// (as parsed from an octal string like "04755") into the os.FileMode
// flags os.Chmod expects.
func FileModeFromUnix(mode uint32) os.FileMode {
	out := os.FileMode(mode & 0o777)
	if mode&0o4000 != 0 {
		out |= os.ModeSetuid
	}
	if mode&0o2000 != 0 {
		out |= os.ModeSetgid
	}
	if mode&0o1000 != 0 {
		out |= os.ModeSticky
	}
	return out
}

// CreateTempSibling creates a uniquely named temporary file in dst's
// directory, with O_EXCL so a pre-planted symlink or predictable
// ".tmp"/".partial" path can't be followed. The caller renames or
// removes the returned path.
func CreateTempSibling(dst string, perm os.FileMode) (*os.File, string, error) {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".fure-tmp-*")
	if err != nil {
		return nil, "", err
	}
	name := f.Name()
	if err := f.Chmod(perm); err != nil {
		f.Close()
		os.Remove(name)
		return nil, "", err
	}
	return f, name, nil
}

// ReadFileLimited reads at most limit bytes from a regular file. It
// follows a final symlink (callers pass user-selected script paths) but
// opens O_NONBLOCK and checks the opened inode, so a FIFO or device at
// the path cannot hang or stream forever. Directories and oversized
// files are rejected.
func ReadFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%s: file too large (max %d bytes)", path, limit)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: file too large (max %d bytes)", path, limit)
	}
	return b, nil
}

// WriteFileAtomic writes data to path via a unique sibling temp file
// and rename, never following a pre-existing destination symlink.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, tmp, err := CreateTempSibling(path, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	// Best-effort directory fsync so the rename itself survives a crash.
	// Some filesystems return EINVAL/EROFS for directory fsync; that's not
	// a reason to fail an otherwise-successful atomic write.
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		syncErr := d.Sync()
		_ = d.Close()
		if syncErr != nil && !errors.Is(syncErr, syscall.EINVAL) && !errors.Is(syncErr, syscall.EROFS) {
			return syncErr
		}
	}
	return nil
}

// BackupFilename returns a collision-resistant filename for an absolute
// path inside a package's backup directory. It includes a hash of the
// full path so paths that flatten to the same readable stem (e.g.
// "/a/b_c" and "/a_b/c") never share a backup, including across the
// prescan and tracer phases which use independent state.
func BackupFilename(path string) string {
	sum := sha256.Sum256([]byte(path))
	stem := strings.TrimPrefix(path, "/")
	if stem == "" {
		stem = "root"
	}
	var b strings.Builder
	for i := 0; i < len(stem) && b.Len() < 120; i++ {
		c := stem[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	stem = strings.Trim(b.String(), ".")
	if stem == "" {
		stem = "root"
	}
	return stem + "-" + hex.EncodeToString(sum[:])
}

// SHA256File hashes a regular file or symlink. For a symlink it hashes the
// link target string with a prefix so it can't collide with a regular file.
// Returns ("", nil) for anything else (socket, pipe, missing).
func SHA256File(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		tgt, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		h := sha256.New()
		h.Write([]byte("symlink:"))
		h.Write([]byte(tgt))
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	if !st.Mode().IsRegular() {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func Exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

type StatInfo struct {
	Mode   os.FileMode
	IsDir  bool
	IsLink bool
	Size   int64
	UID    int
	GID    int
	// Xattrs: name → hex-encoded bytes. Hex so it round-trips cleanly
	// through JSON. Empty when the file has no extended attributes or
	// when the filesystem doesn't support them.
	Xattrs map[string]string
}

func Stat(path string) (*StatInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	si := &StatInfo{
		Mode:   UnixMode(st.Mode()),
		IsDir:  st.IsDir(),
		IsLink: st.Mode()&os.ModeSymlink != 0,
		Size:   st.Size(),
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		si.UID = int(sys.Uid)
		si.GID = int(sys.Gid)
	}
	// Symlinks can carry xattrs (rare) but reading them needs lgetxattr.
	// We only read xattrs for regular files — that's the useful case for
	// installers (capabilities, SELinux labels). Errors are non-fatal.
	if st.Mode().IsRegular() {
		if xa, err := readXattrs(path); err == nil && len(xa) > 0 {
			si.Xattrs = xa
		}
	}
	return si, nil
}

// readXattrs lists every xattr on path and returns a name→hex(value) map.
// Uses syscall.Listxattr/Getxattr so we don't pull in x/sys/unix.
func readXattrs(path string) (map[string]string, error) {
	// First call: size of the name list.
	sz, err := syscall.Listxattr(path, nil)
	if err != nil || sz == 0 {
		return nil, err
	}
	buf := make([]byte, sz)
	n, err := syscall.Listxattr(path, buf)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, name := range strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		vsz, err := syscall.Getxattr(path, name, nil)
		if err != nil {
			continue
		}
		val := make([]byte, vsz)
		m, err := syscall.Getxattr(path, name, val)
		if err != nil {
			continue
		}
		out[name] = hex.EncodeToString(val[:m])
	}
	return out, nil
}

// SetXattrs writes xattrs (name → hex-encoded value) to path, replacing
// whatever was there. Returns the first error from a per-attr setxattr
// but keeps going so the user sees every problem.
func SetXattrs(path string, xa map[string]string) error {
	var first error
	for name, hexVal := range xa {
		val, err := hex.DecodeString(hexVal)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if err := syscall.Setxattr(path, name, val, 0); err != nil {
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// ReconcileXattrs makes path's xattrs match want exactly: removes every
// xattr currently present but not in want, then sets every xattr in
// want. Call it when uninstalling a Modified entry whose pre-image
// state was captured — the install may have ADDED an xattr the file
// never had, and a plain SetXattrs(want) wouldn't undo that.
//
// Returns the first error encountered while still trying the rest,
// so a single failing xattr doesn't block the others.
func ReconcileXattrs(path string, want map[string]string) error {
	var first error
	cur, _ := readXattrs(path)
	for name := range cur {
		if _, keep := want[name]; keep {
			continue
		}
		if err := syscall.Removexattr(path, name); err != nil {
			if first == nil {
				first = err
			}
		}
	}
	if err := SetXattrs(path, want); err != nil && first == nil {
		first = err
	}
	return first
}

// procState reads /proc/<pid>/stat and returns the process state and start
// time (field 22, in clock ticks since boot). The comm field may contain
// spaces and parentheses, so fields are parsed after the last ')'.
func procState(pid int) (state byte, startTime uint64, ok bool) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0, false
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return 0, 0, false
	}
	fields := strings.Fields(s[i+2:])
	if len(fields) < 20 || len(fields[0]) == 0 {
		return 0, 0, false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return fields[0][0], start, true
}

// ProcStartTime returns the kernel start time for pid, or 0 when the
// process is gone or /proc is unavailable. Combined with the PID, this
// distinguishes a still-running recorded process from a later process
// that happened to reuse the same PID.
func ProcStartTime(pid int) uint64 {
	_, start, _ := procState(pid)
	return start
}

// ProcComm returns the short comm name for pid.
func ProcComm(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ProcCmdline returns pid's argv joined with spaces.
func ProcCmdline(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " ")
}

// ProcessAlive reports whether pid is still the same process that was
// recorded with startTime. Zombies count as gone. A zero startTime is
// treated as unknown, not alive, so stale manifests never produce a
// false "still running" claim.
func ProcessAlive(pid int, startTime uint64) bool {
	if pid <= 0 || startTime == 0 {
		return false
	}
	state, start, ok := procState(pid)
	if !ok || start != startTime {
		return false
	}
	switch state {
	case 'Z', 'X', 'x':
		return false
	}
	return true
}
