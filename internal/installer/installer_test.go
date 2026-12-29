package installer

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ferret/ferret/internal/manifest"
	"github.com/ferret/ferret/internal/uninstaller"
)

// skipWithoutStrace guards tests that need the real tracer.
func skipWithoutStrace(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("strace"); err != nil {
		t.Skip("strace not installed; skipping end-to-end")
	}
}

// setupSandbox wires a fresh FERRET_HOME under a tempdir and allow-lists the
// sandbox prefix so the tracker records writes under it (tempdirs live in
// /tmp which is in the default blacklist).
func setupSandbox(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("FERRET_HOME", filepath.Join(root, "ferret"))
	t.Setenv("FERRET_ALLOW_PREFIXES", filepath.Join(root, "prefix"))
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
		"echo hi\nsudo apt install foo\n":             true,
		"#!/bin/bash\nsudo -u user cmd\n":             true,
		"# sudo is needed but we don't use it here":   false,
		`echo "please use sudo on install"` + "\n":    true, // false positive: acceptable
		"doas pkg_add bar\n":                          true,
		"pkexec rm /etc/foo\n":                        true,
		"echo sudoers\n":                              false, // word boundary
		"":                                            false,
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
