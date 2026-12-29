// Package pkgowner tells the installer whether a given path is already
// owned by a native package manager (dpkg/rpm/pacman). When it is,
// fure refuses to delete it on uninstall — removing a file that another
// package depends on would break the host system. We detect this once
// at the end of an install so the result is cached in the manifest.
package pkgowner

import (
	"bufio"
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
)

// Query runs ONE lookup for all paths and returns path → "dpkg:<package>"
// (or rpm:/pacman:). Paths not owned by any PM are absent from the map.
// If no PM is installed, returns an empty map and nil — the caller treats
// this as "nothing is externally owned."
func Query(paths []string) map[string]string {
	if len(paths) == 0 {
		return nil
	}
	if _, err := exec.LookPath("dpkg"); err == nil {
		return queryDpkg(paths)
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		return queryRPM(paths)
	}
	if _, err := exec.LookPath("pacman"); err == nil {
		return queryPacman(paths)
	}
	return nil
}

// queryDpkg calls `dpkg -S <paths...>` and parses "<pkg>: <path>" lines.
// dpkg errors on paths it doesn't know but still outputs matches on stdout,
// so we ignore the exit code. Debian-style /bin → /usr/bin merges mean a
// caller path like /bin/ls may be stored in dpkg as /usr/bin/ls; we resolve
// EvalSymlinks and query both forms so the match lands on the caller's
// original path either way.
func queryDpkg(paths []string) map[string]string {
	out := map[string]string{}
	// For each caller path, compute an alias (symlink-resolved form).
	// We query every distinct form in one dpkg call, then fold matches
	// back onto the caller's original paths.
	aliases := map[string]string{} // queried-form -> original caller path
	var toAsk []string
	for _, p := range paths {
		aliases[p] = p
		toAsk = append(toAsk, p)
		if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != p {
			if _, seen := aliases[resolved]; !seen {
				aliases[resolved] = p
				toAsk = append(toAsk, resolved)
			}
		}
	}
	args := append([]string{"-S", "--"}, toAsk...)
	cmd := exec.Command("dpkg", args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = nil
	_ = cmd.Run()
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, ": ")
		if i < 0 {
			continue
		}
		pkg, p := line[:i], line[i+2:]
		if orig, ok := aliases[p]; ok {
			out[orig] = "dpkg:" + pkg
		}
	}
	return out
}

func queryRPM(paths []string) map[string]string {
	out := map[string]string{}
	for _, p := range paths {
		cmd := exec.Command("rpm", "-qf", "--queryformat", "%{NAME}", p)
		stdout, err := cmd.Output()
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(stdout))
		if name == "" || strings.Contains(name, "not owned") {
			continue
		}
		out[p] = "rpm:" + name
	}
	return out
}

func queryPacman(paths []string) map[string]string {
	out := map[string]string{}
	args := append([]string{"-Qo"}, paths...)
	cmd := exec.Command("pacman", args...)
	stdout, _ := cmd.Output()
	// Format: "/path is owned by pkg version"
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, " is owned by ")
		if i < 0 {
			continue
		}
		p := line[:i]
		rest := line[i+len(" is owned by "):]
		if sp := strings.IndexByte(rest, ' '); sp > 0 {
			rest = rest[:sp]
		}
		out[p] = "pacman:" + rest
	}
	return out
}

// LooksSystemOwned returns true for paths where asking a package manager
// makes sense. Skipping user-home and project-local paths saves a shellout.
func LooksSystemOwned(p string) bool {
	for _, prefix := range []string{
		"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/",
		"/opt/", "/etc/", "/var/lib/",
	} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}
