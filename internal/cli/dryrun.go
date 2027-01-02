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
		data, err := util.ReadFileLimited(*from, util.MaxScriptBytes)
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

	// The sandboxed script must never share a writable host directory with
	// the wrapper: a malicious script could plant symlinks there that the
	// host later follows. Instead the wrapper streams its report to a host
	// file descriptor opened by us; the host staging directory is hidden
	// behind bwrap's tmpfs /tmp and never bind-mounted into the sandbox.
	reportPath := filepath.Join(sandbox, "report.log")
	reportFile, err := os.OpenFile(reportPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer reportFile.Close()

	// Build the bwrap command. We give the sandbox:
	//   - real /usr, /bin, /lib*, /etc read-only (so most tools work)
	//   - tmpfs over /home, /root, /tmp, /var, /opt, /usr/local, /srv
	//     (these are the writable roots we want to isolate)
	//   - the staged script bind-mounted at /tmp/install.sh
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
		"--ro-bind", scriptPath, "/tmp/install.sh",
		"--clearenv",
		"--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--setenv", "LANG", "C.UTF-8",
		"--setenv", "LC_ALL", "C.UTF-8",
		"--setenv", "TERM", "dumb",
		"--setenv", "HOME", "/home/dryrun",
		"--setenv", "FURE_DRYRUN", "1",
		"--chdir", "/tmp",
	}

	// The wrapper runs the install, then emits a simple tab-framed report
	// to its stdout (our host report file):
	//   R<TAB><rc>
	//   T<TAB><type mode path>   (find -printf output for each tmpfs root)
	//   E<TAB><stderr line>      (bounded)
	wrapperScript := `#!/bin/sh
	set +e
	"$1" /tmp/install.sh > /tmp/.fure-stdout 2> /tmp/.fure-stderr
	RC=$?
	printf 'R\t%s\n' "$RC"
	for root in /home /root /tmp /var /opt /usr/local /srv; do
	  find "$root" -mindepth 1 -printf 'T\t%y %m %p\n' 2>/dev/null
	done
	printf 'E\tBEGIN\n'
	if [ ! -L /tmp/.fure-stderr ] && [ -f /tmp/.fure-stderr ]; then
	  head -c 65536 /tmp/.fure-stderr | sed 's/^/E\t/'
	fi
	printf 'E\tEND\n'
	exit $RC
	`
	wrapperPath := filepath.Join(sandbox, "wrap.sh")
	if err := os.WriteFile(wrapperPath, []byte(wrapperScript), 0o755); err != nil {
		return err
	}
	wrap = append(wrap, "--ro-bind", wrapperPath, "/tmp/wrap.sh")

	cmd := exec.Command("bwrap", append(wrap, "/bin/sh", "/tmp/wrap.sh", *shell)...)
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"HOME=/tmp",
		"TERM=dumb",
	}
	cmd.Stdout = reportFile
	cmd.Stderr = io.Discard

	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		if err != nil {
			// non-zero exit from the script is reported via the R line; bwrap
			// itself failing (e.g., missing namespace support) surfaces here.
			if _, ok := err.(*exec.ExitError); !ok {
				return fmt.Errorf("bwrap: %w", err)
			}
		}
	case <-time.After(*timeout):
		_ = cmd.Process.Kill()
		<-done
		fmt.Printf("fure dryrun: killed after %s\n", *timeout)
	}

	// Parse the report we captured directly from the wrapper's stdout.
	if _, err := reportFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	const maxDryrunReport = 16 << 20
	report, _ := io.ReadAll(io.LimitReader(reportFile, maxDryrunReport))
	rc := "?"
	var entries []string
	var stderrLines []string
	for _, line := range strings.Split(string(report), "\n") {
		switch {
		case strings.HasPrefix(line, "R\t"):
			rc = strings.TrimPrefix(line, "R\t")
		case strings.HasPrefix(line, "T\t"):
			e := strings.TrimPrefix(line, "T\t")
			// Drop our own staging files — the install.sh and wrap.sh we
			// bind-mounted at /tmp.
			switch {
			case strings.HasSuffix(e, " /tmp/install.sh"),
				strings.HasSuffix(e, " /tmp/wrap.sh"),
				strings.Contains(e, " /proc"),
				strings.Contains(e, " /dev"):
				continue
			}
			// Rewrite /home/dryrun → ~/ to show the path on the real system.
			e = strings.Replace(e, "/home/dryrun", "~", 1)
			entries = append(entries, e)
		case strings.HasPrefix(line, "E\t"):
			e := strings.TrimPrefix(line, "E\t")
			if e == "BEGIN" || e == "END" {
				continue
			}
			stderrLines = append(stderrLines, e)
		}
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
		fmt.Printf("  ... (%d more)\n", len(entries)-limit)
	}

	// Print any install errors for visibility.
	if len(stderrLines) > 0 {
		fmt.Printf("\n--- script stderr (first 80 lines) ---\n")
		if len(stderrLines) > 80 {
			stderrLines = stderrLines[:80]
		}
		for _, l := range stderrLines {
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
	if resp.ContentLength > util.MaxScriptBytes {
		return fmt.Errorf("script too large: server declared %d bytes (max %d)", resp.ContentLength, util.MaxScriptBytes)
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
	n, err := io.Copy(f, io.LimitReader(resp.Body, util.MaxScriptBytes+1))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if n > util.MaxScriptBytes {
		return fmt.Errorf("script too large (max %d bytes)", util.MaxScriptBytes)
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
