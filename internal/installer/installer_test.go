package installer

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/uninstaller"
)

// skipWithoutStrace guards tests that need the real tracer.
func skipWithoutStrace(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("strace"); err != nil {
		t.Skip("strace not installed; skipping end-to-end")
	}
}

// setupSandbox wires a fresh FURE_HOME under a tempdir and allow-lists the
// sandbox prefix so the tracker records writes under it (tempdirs live in
// /tmp which is in the default blacklist).
func setupSandbox(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("FURE_HOME", filepath.Join(root, "fure"))
	t.Setenv("FURE_ALLOW_PREFIXES", filepath.Join(root, "prefix"))
	return root
}

// writeScript creates a bash install script that drops a known set of files
// into a user-chosen prefix (via $FR_PREFIX).
func writeScript(t *testing.T, path string) {
	t.Helper()
	body := `#!/bin/bash
set -e
mkdir -p "$FR_PREFIX/opt/mytool/bin"
echo '#!/bin/sh' > "$FR_PREFIX/opt/mytool/bin/mytool"
echo 'echo hi' >> "$FR_PREFIX/opt/mytool/bin/mytool"
chmod +x "$FR_PREFIX/opt/mytool/bin/mytool"
echo appended >> "$FR_PREFIX/rc"
`
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestInstallFromLocalFile(t *testing.T) {
	skipWithoutStrace(t)
	root := setupSandbox(t)
	prefix := filepath.Join(root, "prefix")
	os.MkdirAll(prefix, 0o755)
	os.WriteFile(filepath.Join(prefix, "rc"), []byte("original\n"), 0o644)

	script := filepath.Join(root, "install.sh")
	writeScript(t, script)

	t.Setenv("FR_PREFIX", prefix)

	var out, errBuf bytes.Buffer
	err := Install(Options{
		Name: "demo", File: script, Yes: true, Shell: "bash",
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	})
	if err != nil {
		t.Fatalf("install: %v\nstdout: %s\nstderr: %s", err, out.String(), errBuf.String())
	}

	m, err := manifest.Load("demo")
	if err != nil {
		t.Fatal(err)
	}
	foundBin, foundRc := false, false
	for _, f := range m.Files {
		switch f.Path {
		case filepath.Join(prefix, "opt", "mytool", "bin", "mytool"):
			if f.Op != manifest.Created {
				t.Errorf("binary should be CREATED, got %s", f.Op)
			}
			foundBin = true
		case filepath.Join(prefix, "rc"):
			if f.Op != manifest.Modified {
				t.Errorf("rc should be MODIFIED, got %s", f.Op)
			}
			foundRc = true
		}
	}
	if !foundBin || !foundRc {
		t.Fatalf("manifest missing expected entries: %+v", m.Files)
	}
	if m.InstallFailed {
		t.Fatal("InstallFailed should be false for a successful script")
	}
}

func TestInstallFromHTTP(t *testing.T) {
	skipWithoutStrace(t)
	root := setupSandbox(t)
	prefix := filepath.Join(root, "prefix")
	os.MkdirAll(prefix, 0o755)
	os.WriteFile(filepath.Join(prefix, "rc"), []byte("original\n"), 0o644)
	t.Setenv("FR_PREFIX", prefix)

	script := filepath.Join(root, "install.sh")
	writeScript(t, script)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, script)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	err := Install(Options{
		Name: "demo", URL: srv.URL + "/install.sh", Yes: true, Shell: "bash",
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	})
	if err != nil {
		t.Fatalf("install: %v\nstdout: %s\nstderr: %s", err, out.String(), errBuf.String())
	}
	m, err := manifest.Load("demo")
	if err != nil {
		t.Fatal(err)
	}
	if m.Source != srv.URL+"/install.sh" {
		t.Errorf("Source not recorded: %s", m.Source)
	}
}

func TestInstallFailedPropagates(t *testing.T) {
	skipWithoutStrace(t)
	root := setupSandbox(t)
	prefix := filepath.Join(root, "prefix")
	os.MkdirAll(prefix, 0o755)
	t.Setenv("FR_PREFIX", prefix)

	script := filepath.Join(root, "install.sh")
	// Create one file then exit 1.
	os.WriteFile(script, []byte(`#!/bin/bash
mkdir -p "$FR_PREFIX/opt"
echo x > "$FR_PREFIX/opt/created"
exit 1
`), 0o755)

	var out, errBuf bytes.Buffer
	_ = Install(Options{
		Name: "demo", File: script, Yes: true, Shell: "bash",
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	})
	m, err := manifest.Load("demo")
	if err != nil {
		t.Fatal(err)
	}
	if !m.InstallFailed {
		t.Fatal("InstallFailed should be true after a failing script")
	}
}

func TestScriptUsesSudo(t *testing.T) {
	cases := map[string]bool{
		"echo hi\nsudo apt install foo\n":           true,
		"#!/bin/bash\nsudo -u user cmd\n":           true,
		"# sudo is needed but we don't use it here": false,
		`echo "please use sudo on install"` + "\n":  true, // false positive: acceptable
		"doas pkg_add bar\n":                        true,
		"pkexec rm /etc/foo\n":                      true,
		"echo sudoers\n":                            false, // word boundary
		"":                                          false,
	}
	for body, want := range cases {
		dir := t.TempDir()
		p := filepath.Join(dir, "s.sh")
		os.WriteFile(p, []byte(body), 0o644)
		got, _ := scriptUsesSudo(p)
		if got != want {
			t.Errorf("scriptUsesSudo(%q) = %v, want %v", body, got, want)
		}
	}
}

func TestInstallRefusesSudoAsNonRoot(t *testing.T) {
	skipWithoutStrace(t)
	if os.Geteuid() == 0 {
		t.Skip("test asserts non-root behavior; running as root")
	}
	root := setupSandbox(t)
	script := filepath.Join(root, "install.sh")
	os.WriteFile(script, []byte("#!/bin/bash\nsudo echo hi\n"), 0o755)

	var out, errBuf bytes.Buffer
	err := Install(Options{
		Name: "demo", File: script, Yes: true, Shell: "bash",
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	})
	if err == nil {
		t.Fatal("install should refuse a sudo script as non-root")
	}
	if !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("error should mention sudo: %v", err)
	}
}

func TestReinstallRequiresForce(t *testing.T) {
	skipWithoutStrace(t)
	root := setupSandbox(t)
	prefix := filepath.Join(root, "prefix")
	os.MkdirAll(prefix, 0o755)
	os.WriteFile(filepath.Join(prefix, "rc"), []byte(""), 0o644)
	t.Setenv("FR_PREFIX", prefix)

	script := filepath.Join(root, "install.sh")
	writeScript(t, script)

	var out, errBuf bytes.Buffer
	if err := Install(Options{Name: "demo", File: script, Yes: true, Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader("")}); err != nil {
		t.Fatalf("first install: %v", err)
	}
	// Second install without --force should fail.
	err := Install(Options{Name: "demo", File: script, Yes: true, Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader("")})
	if err == nil {
		t.Fatal("second install should refuse without --force")
	}
	// With --force it should succeed.
	if err := Install(Options{Name: "demo", File: script, Yes: true, Force: true, Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader("")}); err != nil {
		t.Fatalf("reinstall --force: %v", err)
	}
	// And uninstall works at the end.
	if _, err := uninstaller.Uninstall(uninstaller.Options{Name: "demo", Stdout: &out, Stderr: &errBuf}); err != nil {
		t.Fatal(err)
	}
}

// TestInstallDaemonOutlivingRootMarksIncomplete is the end-to-end
// regression for daemon handling: the install script spawns a long-lived
// setsid child and exits. Install must return promptly, persist the
// observable files, mark the manifest tracking_incomplete, record the
// daemon with a kernel start time, and warn in both stderr and stdout.
func TestInstallDaemonOutlivingRootMarksIncomplete(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}
	t.Setenv("FURE_USE_STRACE", "") // exercise the default ptrace tracer
	root := setupSandbox(t)
	prefix := filepath.Join(root, "prefix")
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FR_PREFIX", prefix)

	script := filepath.Join(root, "install.sh")
	body := `#!/bin/bash
set -e
setsid /bin/sh -c 'echo $$ > "$FR_PREFIX/daemon.pid"; sleep 0.4; echo late > "$FR_PREFIX/late"; sleep 30' >/dev/null 2>&1 &
echo root > "$FR_PREFIX/root-file"
exit 0
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	start := time.Now()
	err := Install(Options{
		Name: "daemon", File: script, Yes: true, Shell: "bash",
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("install: %v\nstdout: %s\nstderr: %s", err, out.String(), errBuf.String())
	}
	if elapsed > 10*time.Second {
		t.Fatalf("install took %v; it waited on the daemon instead of marking tracking incomplete", elapsed)
	}

	m, err := manifest.Load("daemon")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, d := range m.SpawnedDaemons {
			_ = exec.Command("kill", "-9", strconv.Itoa(d.PID)).Run()
		}
		if b, _ := os.ReadFile(filepath.Join(prefix, "daemon.pid")); len(b) > 0 {
			_ = exec.Command("kill", "-9", strings.TrimSpace(string(b))).Run()
		}
	})

	if !m.TrackingIncomplete {
		t.Error("manifest.TrackingIncomplete = false, want true for a daemon outliving the script")
	}
	if len(m.SpawnedDaemons) == 0 {
		t.Fatal("manifest.SpawnedDaemons is empty; daemon was not recorded")
	}
	for _, d := range m.SpawnedDaemons {
		if d.StartTime == 0 {
			t.Errorf("daemon pid=%d missing StartTime; cannot distinguish PID reuse", d.PID)
		}
	}
	if len(m.Files) == 0 {
		t.Error("manifest has no tracked files; expected at least the prefix/root file")
	}
	if !strings.Contains(errBuf.String(), "WARNING") || !strings.Contains(errBuf.String(), "lower bound") {
		t.Errorf("stderr missing incomplete-tracking warning:\n%s", errBuf.String())
	}
	if !strings.Contains(out.String(), "tracking was incomplete") {
		t.Errorf("stdout missing incomplete-tracking notice:\n%s", out.String())
	}
	idx, err := manifest.LoadIndex()
	if err != nil {
		t.Fatal(err)
	}
	if e := idx.Packages["daemon"]; !e.TrackingIncomplete {
		t.Errorf("index entry TrackingIncomplete = false, want true: %+v", e)
	}
}

// TestInstallSynchronousSetsidChildStaysComplete guards the other side
// of the daemon fix: a child that calls setsid but is waited for before
// the script exits must remain fully tracked and must NOT be labelled a
// daemon or make the manifest incomplete.
func TestInstallSynchronousSetsidChildStaysComplete(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}
	t.Setenv("FURE_USE_STRACE", "")
	root := setupSandbox(t)
	prefix := filepath.Join(root, "prefix")
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FR_PREFIX", prefix)

	script := filepath.Join(root, "install.sh")
	body := `#!/bin/bash
set -e
setsid --wait /bin/sh -c 'mkdir -p "$FR_PREFIX/.sync"; echo child > "$FR_PREFIX/.sync/child-file"'
echo root > "$FR_PREFIX/root-file"
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if err := Install(Options{
		Name: "sync", File: script, Yes: true, Shell: "bash",
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	}); err != nil {
		t.Fatalf("install: %v\nstdout: %s\nstderr: %s", err, out.String(), errBuf.String())
	}
	m, err := manifest.Load("sync")
	if err != nil {
		t.Fatal(err)
	}
	if m.TrackingIncomplete {
		t.Error("TrackingIncomplete = true, want false for a synchronous setsid --wait child")
	}
	if len(m.SpawnedDaemons) != 0 {
		t.Errorf("SpawnedDaemons = %+v, want none", m.SpawnedDaemons)
	}
	want := filepath.Join(prefix, ".sync", "child-file")
	found := false
	for _, f := range m.Files {
		if f.Path == want {
			found = true
			if f.Op != manifest.Created {
				t.Errorf("%s Op = %q, want CREATED", want, f.Op)
			}
		}
	}
	if !found {
		t.Errorf("child file %s missing from manifest; files=%+v", want, m.Files)
	}
}

// TestRestoreDotfilePreservesMode is the end-to-end regression cited by
// installer.go's prescan conversion comment (it did not exist before).
// A prescanned ~/.bashrc with mode 0640 and a user xattr is appended to
// by the install, then uninstall --restore-modified must restore its
// bytes, its mode, and its pre-existing xattr, and remove an xattr added
// during install (when setfattr is available to add one).
func TestRestoreDotfilePreservesMode(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	t.Setenv("FURE_USE_STRACE", "")
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FURE_HOME", filepath.Join(root, "fure"))
	t.Setenv("HOME", home)
	t.Setenv("FURE_ALLOW_PREFIXES", home)

	rc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(rc, []byte("# base\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rc, 0o640); err != nil {
		t.Fatal(err)
	}
	xattrOK := syscall.Setxattr(rc, "user.fure_test", []byte("before"), 0) == nil
	t.Cleanup(func() { _ = syscall.Removexattr(rc, "user.fure_test") })

	script := filepath.Join(root, "install.sh")
	body := `#!/bin/bash
set -e
printf 'export FURE_TEST=1\n' >> "$HOME/.bashrc"
if command -v setfattr >/dev/null 2>&1; then
  setfattr -n user.fure_added -v bad "$HOME/.bashrc" 2>/dev/null || true
fi
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := Install(Options{
		Name: "dot", File: script, Yes: true, Shell: "bash",
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	}); err != nil {
		t.Fatalf("install: %v\nstdout: %s\nstderr: %s", err, out.String(), errBuf.String())
	}
	m, err := manifest.Load("dot")
	if err != nil {
		t.Fatal(err)
	}
	var entry *manifest.File
	for i := range m.Files {
		if m.Files[i].Path == rc {
			entry = &m.Files[i]
			break
		}
	}
	if entry == nil {
		t.Fatalf(".bashrc missing from manifest; files=%+v", m.Files)
	}
	if entry.Op != manifest.Modified {
		t.Errorf(".bashrc Op = %q, want MODIFIED", entry.Op)
	}
	mode, err := strconv.ParseUint(entry.PreMode, 8, 32)
	if err != nil || mode&0o777 != 0o640 {
		t.Errorf("PreMode = %q (parsed %o, err %v), want mode 0640", entry.PreMode, mode&0o777, err)
	}
	if xattrOK {
		if got := entry.PreXattrs["user.fure_test"]; got != "6265666f7265" { // hex("before")
			t.Errorf("PreXattrs[user.fure_test] = %q, want hex(before)", got)
		}
	}

	if _, err := uninstaller.Uninstall(uninstaller.Options{
		Name: "dot", RestoreModified: true, Stdout: &out, Stderr: &errBuf,
	}); err != nil {
		t.Fatalf("uninstall --restore-modified: %v\nstderr: %s", err, errBuf.String())
	}
	st, err := os.Stat(rc)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode().Perm(); got != 0o640 {
		t.Errorf(".bashrc mode after restore = %o, want 0640 (chmod-to-000 regression)", got)
	}
	b, err := os.ReadFile(rc)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "# base\n" {
		t.Errorf(".bashrc content after restore = %q, want %q", string(b), "# base\n")
	}
	if xattrOK {
		buf := make([]byte, 64)
		n, err := syscall.Getxattr(rc, "user.fure_test", buf)
		if err != nil || string(buf[:n]) != "before" {
			t.Errorf("pre-existing xattr after restore = %q, err=%v; want before", string(buf[:n]), err)
		}
		if _, err := syscall.Getxattr(rc, "user.fure_added", buf); err == nil {
			t.Error("installer-added xattr user.fure_added survived --restore-modified")
		}
	}
}
