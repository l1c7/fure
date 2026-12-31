// Package sysobs collects beyond-filesystem observations about an
// install: listening sockets in /proc/net, kernel modules in /proc/modules,
// user/group diffs in /etc/passwd and /etc/group, daemons that outlive
// the install, and file capabilities set via setcap.
//
// The tracer captures some of this per-syscall (connect(2), execve
// binaries). What's here is complementary: before/after snapshots that
// catch things the tracer misses — a daemon that opens its listener via
// io_uring, a kernel module loaded by modprobe, or a daemon the install
// double-forks and reparents.
package sysobs

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/util"
)

// Snapshot is the state we capture before and after an install. Diffing
// two Snapshots produces the per-manifest signals.
type Snapshot struct {
	Listeners map[string]manifest.Listener // key: proto|addr|port
	Modules   map[string]bool              // module name
	Users     map[string]bool              // username
	Groups    map[string]bool              // group name
	PIDs      map[int]bool                 // alive-at-snapshot pids
}

// Take reads every proc/etc file the sysobs diff cares about. Errors are
// non-fatal: a missing /etc/passwd shouldn't block an install from being
// tracked — we just lose the diff for that one axis.
func Take() Snapshot {
	s := Snapshot{
		Listeners: map[string]manifest.Listener{},
		Modules:   map[string]bool{},
		Users:     map[string]bool{},
		Groups:    map[string]bool{},
		PIDs:      map[int]bool{},
	}
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"} {
		for _, l := range parseProcNetINet(p) {
			s.Listeners[l.Proto+"|"+l.Addr+"|"+strconv.Itoa(l.Port)] = l
		}
	}
	for _, l := range parseProcNetUnix() {
		s.Listeners[l.Proto+"|"+l.Addr+"|0"] = l
	}
	for _, m := range parseProcModules() {
		s.Modules[m] = true
	}
	for _, u := range parseNameColumn("/etc/passwd") {
		s.Users[u] = true
	}
	for _, g := range parseNameColumn("/etc/group") {
		s.Groups[g] = true
	}
	for _, pid := range listPIDs() {
		s.PIDs[pid] = true
	}
	return s
}

// Diff returns the manifest-shaped delta of post - pre. Preserves order
// stability: lists are sorted so manifest output is reproducible.
func Diff(pre, post Snapshot) (listeners []manifest.Listener, modules, users, groups []string) {
	for k, l := range post.Listeners {
		if _, ok := pre.Listeners[k]; !ok {
			listeners = append(listeners, l)
		}
	}
	sort.Slice(listeners, func(i, j int) bool {
		if listeners[i].Proto != listeners[j].Proto {
			return listeners[i].Proto < listeners[j].Proto
		}
		if listeners[i].Addr != listeners[j].Addr {
			return listeners[i].Addr < listeners[j].Addr
		}
		return listeners[i].Port < listeners[j].Port
	})
	for m := range post.Modules {
		if !pre.Modules[m] {
			modules = append(modules, m)
		}
	}
	sort.Strings(modules)
	for u := range post.Users {
		if !pre.Users[u] {
			users = append(users, u)
		}
	}
	sort.Strings(users)
	for g := range post.Groups {
		if !pre.Groups[g] {
			groups = append(groups, g)
		}
	}
	sort.Strings(groups)
	return
}

// SpawnedDaemons returns processes still alive after an install that
// weren't alive before AND were reparented to init (ppid=1), AND whose
// cmdline references a file in `ownedPaths`. Those are the daemons the
// install started that will outlive it.
func SpawnedDaemons(pre Snapshot, ownedPaths map[string]bool) []manifest.Daemon {
	var out []manifest.Daemon
	for _, pid := range listPIDs() {
		if pre.PIDs[pid] {
			continue // already running before install
		}
		ppid := procPPID(pid)
		if ppid != 1 {
			continue // still has a live parent; not a daemon yet
		}
		cmdline := procCmdline(pid)
		if cmdline == "" {
			continue
		}
		if !referencesOwned(cmdline, ownedPaths) {
			continue
		}
		start := util.ProcStartTime(pid)
		if start == 0 {
			continue // exited between the /proc scan and now
		}
		out = append(out, manifest.Daemon{
			PID:       pid,
			StartTime: start,
			Comm:      procComm(pid),
			Cmdline:   cmdline,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// FileCapabilities returns a map of `path -> hex(security.capability)`
// for every path in `paths` that has the xattr set. Captures setcap'd
// binaries the install produced — a file-capability bit carries
// different, often stronger privilege than setuid, and native unix tools
// don't make it obvious.
func FileCapabilities(paths []string) map[string]string {
	out := map[string]string{}
	for _, p := range paths {
		val := readCapXattr(p)
		if val != "" {
			out[p] = val
		}
	}
	return out
}

// ------------- parsers -------------

// parseProcNetINet reads /proc/net/tcp{,6} or /proc/net/udp{,6} and
// returns the listeners (st=0A for TCP LISTEN, or UDP with local port
// bound but no remote). For simplicity we include every row keyed by
// local address; the diff logic will only keep rows that weren't there
// pre-install, so transient established sockets usually wash out.
func parseProcNetINet(path string) []manifest.Listener {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	proto := filepath.Base(path) // "tcp", "tcp6", "udp", "udp6"
	var out []manifest.Listener
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // header
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		local := fields[1]  // "0100007F:1F40"
		remote := fields[2] // "00000000:0000" when unbound to a peer
		state := fields[3]  // "0A" = LISTEN
		isTCP := strings.HasPrefix(proto, "tcp")
		if isTCP && state != "0A" {
			continue // only listeners for TCP; established will churn
		}
		addrPart, portPart, ok := strings.Cut(local, ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseInt(portPart, 16, 32)
		if err != nil {
			continue
		}
		// UDP filter: /proc/net/udp lists every UDP socket, including
		// short-lived DNS resolver sockets bound to a random ephemeral
		// port. Those aren't listeners in any useful sense. Keep UDP
		// only when the local port is well-known (<10000) OR the
		// socket is unconnected and bound on a local address other than
		// 0.0.0.0 (a real service rather than a client resolver).
		if !isTCP {
			if port >= 10000 {
				continue
			}
			_, rp, _ := strings.Cut(remote, ":")
			if rp != "0000" {
				continue // connected UDP; it's a client socket, not a listener
			}
		}
		addr := decodeHexIP(addrPart)
		if addr == "" {
			continue
		}
		out = append(out, manifest.Listener{
			Proto: proto,
			Addr:  addr,
			Port:  int(port),
		})
	}
	return out
}

// decodeHexIP parses the funky little-endian hex IP from /proc/net/*. For
// IPv4 the 4 bytes are stored in reverse order; for IPv6 each 4-byte
// group is in host byte order.
func decodeHexIP(hexStr string) string {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return ""
	}
	switch len(b) {
	case 4:
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	case 16:
		// Each 32-bit word is in little-endian; reverse per-word.
		ordered := make([]byte, 16)
		for i := 0; i < 4; i++ {
			ordered[i*4+0] = b[i*4+3]
			ordered[i*4+1] = b[i*4+2]
			ordered[i*4+2] = b[i*4+1]
			ordered[i*4+3] = b[i*4+0]
		}
		parts := make([]string, 8)
		for i := 0; i < 8; i++ {
			parts[i] = fmt.Sprintf("%x", uint16(ordered[i*2])<<8|uint16(ordered[i*2+1]))
		}
		return strings.Join(parts, ":")
	}
	return ""
}

// parseProcNetUnix returns listening AF_UNIX sockets. State 01 =
// LISTENING, Flags include 00010000 (SO_ACCEPTCON) for a bound one. We
// take anything with a path and either flag set, since many daemons use
// SOCK_DGRAM paths that never set LISTEN.
func parseProcNetUnix() []manifest.Listener {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []manifest.Listener
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		path := fields[7]
		if path == "" || !strings.HasPrefix(path, "/") {
			continue // abstract sockets print nothing here; skip
		}
		out = append(out, manifest.Listener{
			Proto: "unix", Addr: path,
		})
	}
	return out
}

func parseProcModules() []string {
	f, err := os.Open("/proc/modules")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 0 {
			out = append(out, fields[0])
		}
	}
	return out
}

// parseNameColumn reads /etc/passwd or /etc/group and returns the first
// colon-separated field of each line. Missing file returns nil without
// error (sysobs is best-effort).
func parseNameColumn(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// listPIDs reads /proc and returns every numeric entry (process PIDs).
func listPIDs() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		out = append(out, pid)
	}
	return out
}

func procPPID(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// Format: pid (comm) state ppid ...
	// comm may contain spaces/parens; we locate the last ')' then field 2 after it.
	content := string(data)
	i := strings.LastIndexByte(content, ')')
	if i < 0 || i+2 >= len(content) {
		return 0
	}
	fields := strings.Fields(content[i+2:])
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}

func procCmdline(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	// Cmdline uses NUL between args; replace with spaces for display.
	s := strings.ReplaceAll(strings.TrimRight(string(data), "\x00"), "\x00", " ")
	return s
}

func procComm(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func referencesOwned(cmdline string, owned map[string]bool) bool {
	for p := range owned {
		if p == "" {
			continue
		}
		if strings.Contains(cmdline, p) {
			return true
		}
	}
	return false
}

// readCapXattr returns hex(security.capability) if present on path, else "".
func readCapXattr(path string) string {
	sz, err := syscall.Getxattr(path, "security.capability", nil)
	if err != nil || sz == 0 {
		return ""
	}
	buf := make([]byte, sz)
	n, err := syscall.Getxattr(path, "security.capability", buf)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(buf[:n])
}
