// Package sandbox runs an install, and later re-runs the installed
// program, inside a persistent bubblewrap environment. The host
// filesystem is not written to by the install — everything the script
// creates lands under $FURE_HOME/sandboxes/<name>/.
//
// Design:
//   - install: fetch the script, run under bwrap in an isolated
//     mount namespace with (a) read-only binds for host system libs
//     (/bin, /usr, /etc, /lib*), (b) a per-sandbox writable $HOME at
//     /root, and (c) a per-sandbox writable prefix at /opt/<name>
//     (exported to the install as $FURE_PREFIX). Install scripts
//     that respect $HOME-based or $FURE_PREFIX install targets work
//     naturally; those that insist on writing /usr/local without an
//     env-var opt-out will fail with EPERM (honest limit).
//   - run <name> [args...]: re-attach the same bind mounts and exec
//     the user-provided entry point. `--net=share` drops the network
//     namespace; default is isolated.
//   - uninstall <name>: rm -rf the sandbox dir.
//
// Trust model: this is NOT a security boundary against a determined
// attacker — it's an isolation layer against *mistakes* and *routine
// installer behavior*. An install that tries to kernel-exploit out
// will still win (we're unprivileged user namespaces, same as Flatpak).
// What it buys you: a known-clean rollback (just rm the dir), and a
// place to run software without it touching your real home.
//
// Why no overlay-of-/: unprivileged user namespaces can't DAC-override
// files whose owner uid isn't mapped, so writes to a lowerdir=/usr
// fail even as "root-in-ns". We tried; this is the honest workaround.
package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/util"
)

// Metadata is persisted alongside the overlay. Enough info for `fure
// list --sandbox` and `fure run` to work without extra flags once the
// user has run install --sandbox --entry X once.
type Metadata struct {
	Name         string    `json:"name"`
	Source       string    `json:"source,omitempty"`
	InstalledAt  time.Time `json:"installed_at"`
	ScriptSHA256 string    `json:"script_sha256,omitempty"`
	Entry        string    `json:"entry,omitempty"`
	InstallRC    int       `json:"install_rc"`
	NetDefault   string    `json:"net_default"` // "none" or "share"
}

type InstallOpts struct {
	Name    string
	URL     string
	File    string
	Entry   string // path to the binary that `fure run` should exec
	Shell   string
	Net     string // "none" (default) or "share"
	Timeout time.Duration
	Yes     bool
	Stdout  io.Writer
	Stderr  io.Writer
	Stdin   io.Reader
}

type RunOpts struct {
	Name   string
	Args   []string
	Entry  string // overrides metadata if set
	Net    string // "none" | "share"; overrides metadata if set
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Install creates (or replaces) a sandboxed install for opts.Name.
// Returns an error if bwrap is missing, the fetch fails, or bwrap
// itself fails to start the sandbox.
func Install(opts InstallOpts) error {
	if opts.Name == "" {
		return errors.New("sandbox install: name required")
	}
	if opts.URL == "" && opts.File == "" {
		return errors.New("sandbox install: URL or --from required")
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		return fmt.Errorf("bwrap not found — install bubblewrap (apt install bubblewrap)")
	}
	if err := paths.ValidName(opts.Name); err != nil {
		return fmt.Errorf("sandbox install: %w", err)
	}
	if err := validateNet(opts.Net); err != nil {
		return fmt.Errorf("sandbox install: %w", err)
	}
	if err := paths.EnsureDataDir(); err != nil {
		return err
	}
	shell := opts.Shell
	if shell == "" {
		shell = "bash"
	}
	net := opts.Net
	if net == "" {
		net = "none"
	}
	if err := validateNet(net); err != nil {
		return fmt.Errorf("sandbox install: %w", err)
	}

	dir := paths.SandboxDir(opts.Name)
	_, statErr := os.Lstat(dir)
	hadExisting := statErr == nil
	if statErr != nil && !os.IsNotExist(statErr) {
		return fmt.Errorf("sandbox: inspect previous %s: %w", dir, statErr)
	}
	if err := os.MkdirAll(paths.SandboxesDir(), 0o755); err != nil {
		return err
	}

	// Build the replacement in a sibling staging directory and only swap it
	// into place after the download and install run have succeeded. The
	// previous sandbox (including its persistent home/prefix) stays intact
	// if the fetch or install fails.
	stagingDir, err := os.MkdirTemp(paths.SandboxesDir(), ".staging-"+opts.Name+"-")
	if err != nil {
		return err
	}
	promoted := false
	defer func() {
		if !promoted {
			_ = os.RemoveAll(stagingDir)
		}
	}()
	home := filepath.Join(stagingDir, "home")
	prefix := filepath.Join(stagingDir, "prefix")
	for _, d := range []string{home, prefix} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}

	scriptPath := filepath.Join(stagingDir, "install.sh")
	if opts.URL != "" {
		if err := fetch(opts.URL, scriptPath); err != nil {
			return fmt.Errorf("fetch %s: %w", opts.URL, err)
		}
	} else {
		data, err := util.ReadFileLimited(opts.File, util.MaxScriptBytes)
		if err != nil {
			return err
		}
		if err := os.WriteFile(scriptPath, data, 0o755); err != nil {
			return err
		}
	}
	scriptHash, hashErr := util.SHA256File(scriptPath)
	if hashErr != nil {
		return fmt.Errorf("sandbox: hash %s: %w", scriptPath, hashErr)
	}
	if scriptHash == "" {
		return fmt.Errorf("sandbox: hash %s: empty hash", scriptPath)
	}
	fmt.Fprintf(opts.Stdout, "fure sandbox: script sha256 = %s\n", scriptHash)

	bw := buildBwrap(stagingDir, home, prefix, opts.Name, net)
	bw = append(bw,
		"--ro-bind", scriptPath, "/tmp/install.sh",
		"--setenv", "FURE_SANDBOX", "1",
		"--chdir", "/tmp",
		"--",
		shell, "/tmp/install.sh",
	)

	fmt.Fprintf(opts.Stdout, "fure sandbox: running install in isolated prefix /opt/%s (HOME=/root, net=%s)\n", opts.Name, net)
	cmd := exec.Command("bwrap", bw...)
	cmd.Env = sandboxEnv()
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.Stdin = opts.Stdin
	rc := 0
	if err := runWithTimeout(cmd, opts.Timeout); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			return fmt.Errorf("bwrap: %w", err)
		}
	}

	md := Metadata{
		Name: opts.Name, Source: opts.URL,
		InstalledAt:  time.Now().UTC(),
		ScriptSHA256: scriptHash,
		Entry:        opts.Entry,
		InstallRC:    rc,
		NetDefault:   net,
	}
	if err := writeMetadataAt(stagingDir, md); err != nil {
		return err
	}
	// A failed replacement must not destroy a previously working sandbox.
	// A first-time failed install is still preserved (with metadata) so it
	// can be inspected or removed.
	if rc != 0 && hadExisting {
		fmt.Fprintf(opts.Stderr, "fure sandbox: install script exited %d — previous sandbox %q preserved\n", rc, opts.Name)
		return fmt.Errorf("sandbox install %q: install script exited with status %d (previous sandbox preserved)", opts.Name, rc)
	}
	if err := promoteSandboxDir(stagingDir, dir, hadExisting); err != nil {
		return fmt.Errorf("sandbox: promote replacement: %w", err)
	}
	promoted = true

	if rc != 0 {
		fmt.Fprintf(opts.Stderr, "fure sandbox: install script exited %d — sandbox state preserved; run `fure run %s` to try it anyway\n", rc, opts.Name)
		return fmt.Errorf("sandbox install %q: install script exited with status %d (sandbox state preserved)", opts.Name, rc)
	}
	fmt.Fprintf(opts.Stdout, "fure sandbox: installed %q (entry=%s)\n", opts.Name, firstNonEmpty(opts.Entry, "<unset — pass --entry on run>"))
	return nil
}

// Run execs the entry point of a sandboxed install. Writes land in the
// same upper/work overlay — persistent across runs.
func Run(opts RunOpts) error {
	if err := paths.ValidName(opts.Name); err != nil {
		return fmt.Errorf("sandbox run: %w", err)
	}
	if err := paths.ValidateRootStore(); err != nil {
		return err
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		return fmt.Errorf("bwrap not found — install bubblewrap")
	}
	md, err := loadMetadata(opts.Name)
	if err != nil {
		return err
	}
	entry := opts.Entry
	if entry == "" {
		entry = md.Entry
	}
	if entry == "" {
		return fmt.Errorf("sandbox %q has no entry point recorded; pass --entry PATH", opts.Name)
	}
	net := opts.Net
	if net == "" {
		net = md.NetDefault
	}
	if net == "" {
		net = "none"
	}
	if err := validateNet(net); err != nil {
		return fmt.Errorf("sandbox run: %w", err)
	}
	dir := paths.SandboxDir(opts.Name)
	home := filepath.Join(dir, "home")
	prefix := filepath.Join(dir, "prefix")

	bw := buildBwrap(dir, home, prefix, opts.Name, net)
	bw = append(bw, "--chdir", "/root", "--")
	bw = append(bw, entry)
	bw = append(bw, opts.Args...)

	cmd := exec.Command("bwrap", bw...)
	cmd.Env = sandboxEnv()
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.Stdin = opts.Stdin
	return cmd.Run()
}

// Uninstall deletes the sandbox dir for the given name. No undo — the
// overlay is gone. Returns nil if the sandbox doesn't exist.
func Uninstall(name string) error {
	if err := paths.ValidName(name); err != nil {
		return fmt.Errorf("sandbox uninstall: %w", err)
	}
	if err := paths.ValidateRootStore(); err != nil {
		return err
	}
	dir := paths.SandboxDir(name)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil
	}
	return os.RemoveAll(dir)
}

// List returns the names of installed sandboxes, sorted.
func List() ([]string, error) {
	if err := paths.ValidateRootStore(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(paths.SandboxesDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// Load returns the metadata for a sandbox by name.
func Load(name string) (*Metadata, error) { return loadMetadata(name) }

// ---------------- helpers ----------------

// buildBwrap composes the bwrap invocation. Design: we don't overlay
// root-owned host directories — unprivileged user namespaces can't
// override DAC on files whose owner isn't mapped, which makes
// /usr/local and /etc writes fail even as "root-in-ns". Instead we
// ro-bind the host read-only and give the install TWO persistent
// writable locations fully owned by us:
//
//   - /root (HOME)         — standard user-prefix target; most modern
//     curl|bash tools (bun, rustup, uv, deno,
//     nvm, mise, pipx, pnpm) write here.
//   - /opt/<name>          — for installers that want a fixed prefix;
//     we create it writable and expose it via
//     FURE_PREFIX so install scripts that read
//     that env var honor it.
//
// Installers that insist on writing to /usr/local without an env-var
// opt-out don't work in the sandbox — the EPERM will surface clearly.
// That's an honest limit, not a bug.
func buildBwrap(root, home, prefix, name, net string) []string {
	bw := []string{
		"--die-with-parent",
		"--unshare-user",
		"--uid", "0",
		"--gid", "0",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup-try",
		"--new-session",
		"--proc", "/proc",
		"--dev", "/dev",
	}
	// Read-only host filesystem. /bin + /lib* are symlinks to /usr on
	// modern distros, so mounting both costs nothing. Non-existent
	// paths are skipped by -try.
	for _, p := range []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr", "/etc"} {
		bw = append(bw, "--ro-bind-try", p, p)
	}
	// Ephemeral writable namespaces.
	bw = append(bw,
		"--tmpfs", "/tmp",
		"--tmpfs", "/run",
		"--tmpfs", "/var",
		"--tmpfs", "/opt",
	)
	// Persistent writable locations:
	//   /root          — HOME, bound from our per-sandbox dir
	//   /opt/<name>    — stable install prefix, bound from our per-sandbox dir
	bw = append(bw,
		"--bind", home, "/root",
		"--bind", prefix, filepath.Join("/opt", name),
		"--clearenv",
		"--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--setenv", "LANG", "C.UTF-8",
		"--setenv", "LC_ALL", "C.UTF-8",
		"--setenv", "TERM", "dumb",
		"--setenv", "HOME", "/root",
		"--setenv", "USER", "root",
		"--setenv", "FURE_PREFIX", filepath.Join("/opt", name),
		"--setenv", "FURE_SANDBOX_NAME", name,
	)
	if net == "none" {
		bw = append(bw, "--unshare-net")
	}
	return bw
}

func fetch(url, dst string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "fure-sandbox/dev")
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
	f, tmp, err := util.CreateTempSibling(dst, 0o755)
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
		return fmt.Errorf("short read: got %d want %d", n, resp.ContentLength)
	}
	if n == 0 {
		return fmt.Errorf("empty body from %s", url)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func runWithTimeout(cmd *exec.Cmd, timeout time.Duration) error {
	if timeout <= 0 {
		return cmd.Run()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return fmt.Errorf("sandbox: killed after %s", timeout)
	}
}

func saveMetadata(name string, md Metadata) error {
	if err := paths.EnsureDataDir(); err != nil {
		return err
	}
	return writeMetadataAt(paths.SandboxDir(name), md)
}

func writeMetadataAt(dir string, md Metadata) error {
	if err := paths.ValidName(md.Name); err != nil {
		return err
	}
	b, err := json.MarshalIndent(md, "", "  ")
	if err != nil {
		return err
	}
	return util.WriteFileAtomic(filepath.Join(dir, "fure.json"), b, 0o644)
}

// sandboxEnv is the minimal environment bwrap itself receives. The
// sandboxed child additionally gets --clearenv plus an explicit allowlist
// in buildBwrap, so host tokens/credentials are never inherited.
func sandboxEnv() []string {
	return []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"HOME=/root",
		"TERM=dumb",
	}
}

// promoteSandboxDir swaps stagingDir into dir. If an old sandbox exists it
// is renamed aside first and restored when the promotion rename fails.
func promoteSandboxDir(stagingDir, dir string, hadExisting bool) error {
	if !hadExisting {
		if err := os.Rename(stagingDir, dir); err != nil {
			return err
		}
		return nil
	}
	parent := filepath.Dir(dir)
	oldPath, err := os.MkdirTemp(parent, ".old-"+filepath.Base(dir)+"-")
	if err != nil {
		return err
	}
	if err := os.Remove(oldPath); err != nil {
		return err
	}
	if err := os.Rename(dir, oldPath); err != nil {
		return err
	}
	if err := os.Rename(stagingDir, dir); err != nil {
		if rollbackErr := os.Rename(oldPath, dir); rollbackErr != nil {
			return fmt.Errorf("%v (rollback also failed: %v; old sandbox left at %s)", err, rollbackErr, oldPath)
		}
		return err
	}
	_ = os.RemoveAll(oldPath)
	return nil
}

func loadMetadata(name string) (*Metadata, error) {
	if err := paths.ValidName(name); err != nil {
		return nil, err
	}
	if err := paths.ValidateRootStore(); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(paths.SandboxDir(name), "fure.json"))
	if err != nil {
		return nil, fmt.Errorf("load sandbox %q: %w", name, err)
	}
	var md Metadata
	if err := json.Unmarshal(b, &md); err != nil {
		return nil, err
	}
	return &md, nil
}

func validateNet(net string) error {
	switch net {
	case "", "none", "share":
		return nil
	default:
		return fmt.Errorf("invalid --net policy %q (want none or share)", net)
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
