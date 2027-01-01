package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/l1c7/fure/internal/util"
)

// cmdDryRunImpl runs the install script inside a bubblewrap sandbox with
// an overlay over /, then diffs the overlay's upper layer to show what
// the install would have touched. Nothing persists: the overlay is
// discarded on exit.
//
// Why bwrap: unshare + overlay is finicky to script safely; bwrap already
// handles the pid/mount namespace setup, propagation flags, and tears
// itself down cleanly. We require it to be installed; fure itself cannot
// mount filesystems from Go portably.
func cmdDryRunImpl(args []string) error {
	positionals, flags := splitPositionalFlags(args, map[string]bool{
		"--from": true, "-from": true, "--shell": true, "-shell": true,
		"--timeout": true, "-timeout": true,
	})
	fs := flag.NewFlagSet("dryrun", flag.ContinueOnError)
	from := fs.String("from", "", "local script path (instead of URL)")
	shell := fs.String("shell", "bash", "interpreter")
	timeout := fs.Duration("timeout", 2*time.Minute,
		"kill the sandboxed script after this (default 2m)")
	keep := fs.Bool("keep", false,
		"leave the sandbox overlay dir behind for manual inspection")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		return errors.New("dryrun needs bubblewrap (bwrap). Install: sudo apt install bubblewrap  (or `dnf/pacman install bubblewrap`)")
	}
	if len(positionals) == 0 {
		return errors.New("dryrun: missing <name>")
	}
	name := positionals[0]
	var url string
	if len(positionals) > 1 {
		url = positionals[1]
	}
	if *from == "" && url == "" {
		return errors.New("dryrun: either a URL or --from FILE is required")
	}

	// Scratch dir for the overlay. We never mount it — we hand its
	// subdirs to bwrap as upperdir/workdir for each path we overlay.
	sandbox, err := os.MkdirTemp("", "fure-dryrun-*")
	if err != nil {
		return err
	}
	if !*keep {
		defer os.RemoveAll(sandbox)
	}

	// Stage the script. For a URL we fetch it first (same as install), then
	// pass it into the sandbox as a bind mount.
	scriptPath := filepath.Join(sandbox, "install.sh")
	if url != "" {
		if err := fetchURL(url, scriptPath); err != nil {
			return fmt.Errorf("fetch %s: %w", url, err)
		}
	} else {
		data, err := os.ReadFile(*from)
		if err != nil {
			return err
		}
		if err := os.WriteFile(scriptPath, data, 0o755); err != nil {
			return err
		}
	}
	if sha, _ := util.SHA256File(scriptPath); sha != "" {
		fmt.Printf("fure dryrun: script sha256 = %s\n", sha)
	}

	// Pre-snapshot: hash every file under the roots we care about so we
	// can diff after the sandboxed run. bwrap gives us a tmpfs over each
	// root inside the sandbox, so writes there don't touch the real fs —
	// but to show "what the script would have done" we also want to know
	// what OUT changed vs IN. We compare the pre-snapshot of the real fs
	// against the post-state visible inside the sandbox (captured via
	// a small helper the script wraps itself).
	//
	// Simpler approach taken here: bwrap with tmpfs over writable roots.
	// After the script exits, we capture `find` output from the sandbox's
	// tmpfs via a staged output dir. No pre-snapshot comparison needed
	// because the tmpfs starts empty — any file in it after the script
	// runs is a change the real filesystem would have seen.

	// Output dir the sandbox writes a report into.
	reportDir := filepath.Join(sandbox, "report")
	if err := os.MkdirAll(reportDir, 0o755); err != nil {
		return err
	}

	// Build the bwrap command. We give the sandbox:
	//   - real /usr, /bin, /lib*, /etc read-only (so most tools work)
	//   - tmpfs over /home, /root, /tmp, /var, /opt, /usr/local, /srv
	//     (these are the writable roots we want to isolate)
	//   - the staged script bind-mounted at /tmp/install.sh
	//   - the report dir bind-mounted at /out (writable)
	//   - PID namespace, no net, no uid mapping
	wrap := []string{
		"--die-with-parent",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-net",
		"--unshare-cgroup-try",
		"--new-session",
		"--proc", "/proc",
		"--dev", "/dev",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/sbin", "/sbin",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind", "/etc", "/etc",
		"--tmpfs", "/home",
		"--tmpfs", "/root",
		"--tmpfs", "/tmp",
		"--tmpfs", "/var",
		"--tmpfs", "/opt",
		"--tmpfs", "/usr/local",
		"--tmpfs", "/srv",
		"--bind", reportDir, "/out",
		"--ro-bind", scriptPath, "/tmp/install.sh",
		"--setenv", "HOME", "/home/dryrun",
		"--setenv", "FURE_DRYRUN", "1",
		"--chdir", "/tmp",
	}

	// The wrapper script snapshots /home + /root + /tmp + /var + /opt +
	// /usr/local + /srv AFTER the install, then prints that list + the
	// install's stdout/stderr to /out.
	wrapperScript := `#!/bin/sh
set +e
"$1" /tmp/install.sh > /out/stdout.log 2> /out/stderr.log
RC=$?
echo $RC > /out/rc
# Walk every tmpfs root and list what was written. The tmpfs is empty
# at bwrap-start, so every file we see here is a change the real
# filesystem would have taken.
for root in /home /root /tmp /var /opt /usr/local /srv; do
  find "$root" -mindepth 1 -printf "%y %m %p\n" 2>/dev/null
done > /out/touched
exit $RC
`
	wrapperPath := filepath.Join(sandbox, "wrap.sh")
	if err := os.WriteFile(wrapperPath, []byte(wrapperScript), 0o755); err != nil {
		return err
	}
	wrap = append(wrap, "--ro-bind", wrapperPath, "/tmp/wrap.sh")

	cmd := exec.Command("bwrap", append(wrap, "/bin/sh", "/tmp/wrap.sh", *shell)...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		if err != nil {
			// non-zero exit from the script is reported via /out/rc; bwrap
			// itself failing (e.g., missing namespace support) surfaces here.
			if _, ok := err.(*exec.ExitError); !ok {
				return fmt.Errorf("bwrap: %w", err)
			}
		}
	case <-time.After(*timeout):
		_ = cmd.Process.Kill()
		fmt.Printf("fure dryrun: killed after %s\n", *timeout)
	}

	// Parse the report.
	rcBytes, _ := os.ReadFile(filepath.Join(reportDir, "rc"))
	rc := strings.TrimSpace(string(rcBytes))

	touched, _ := os.ReadFile(filepath.Join(reportDir, "touched"))
	raw := strings.Split(strings.TrimSpace(string(touched)), "\n")
	var entries []string
	for _, e := range raw {
		if e == "" {
			continue
		}
		// Drop our own staging files — the install.sh and wrap.sh we
		// bind-mounted at /tmp, plus anything bwrap created under /out.
		switch {
		case strings.HasSuffix(e, " /tmp/install.sh"),
			strings.HasSuffix(e, " /tmp/wrap.sh"),
			strings.Contains(e, " /out"),
			strings.Contains(e, " /proc"),
			strings.Contains(e, " /dev"):
			continue
		}
		// Rewrite /home/dryrun → ~/ to show the path on the real system.
		e = strings.Replace(e, "/home/dryrun", "~", 1)
		entries = append(entries, e)
	}
	sort.Strings(entries)

	fmt.Printf("\nfure dryrun: %q — script rc %s, %d files/dirs the install would touch\n",
		name, rc, len(entries))
	limit := 50
	if len(entries) < limit {
		limit = len(entries)
	}
	for _, e := range entries[:limit] {
		fmt.Printf("  %s\n", e)
	}
	if len(entries) > limit {
		fmt.Printf("  ... (%d more; see %s)\n", len(entries)-limit, filepath.Join(reportDir, "touched"))
	}

	// Print any install errors for visibility.
	if stderr, _ := os.ReadFile(filepath.Join(reportDir, "stderr.log")); len(stderr) > 0 {
		fmt.Printf("\n--- script stderr (first 80 lines) ---\n")
		lines := strings.Split(string(stderr), "\n")
		if len(lines) > 80 {
			lines = lines[:80]
		}
		for _, l := range lines {
			fmt.Printf("  %s\n", l)
		}
	}
	if *keep {
		fmt.Printf("\n(sandbox left at %s for inspection)\n", sandbox)
	}
	fmt.Println("\nnothing was written to your real filesystem.")
	return nil
}

// fetchURL downloads to path with Content-Length verification and an
// atomic rename from <path>.partial so a truncated transfer can't leave
// a runnable half-script in place. Mirrors installer.fetch.
func fetchURL(url, path string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "fure-dryrun/dev")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	f, tmp, err := util.CreateTempSibling(path, 0o755)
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
	n, err := io.Copy(f, resp.Body)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return fmt.Errorf("short read: got %d bytes, server declared %d", n, resp.ContentLength)
	}
	if n == 0 {
		return fmt.Errorf("empty body from %s", url)
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
