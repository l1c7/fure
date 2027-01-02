package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/l1c7/fure/internal/paths"
)

func withTempFureHome(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("FURE_HOME", d)
	return d
}

// TestUninstallRejectsInvalidName is the regression test for the
// "fure sandbox uninstall ../../victim" attack vector. The name
// goes through paths.ValidName before any os.RemoveAll can run, so
// a traversal name returns an error and touches nothing.
func TestUninstallRejectsInvalidName(t *testing.T) {
	root := withTempFureHome(t)
	victim := filepath.Join(filepath.Dir(root), "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(victim) })
	if err := os.WriteFile(filepath.Join(victim, "sentinel"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []string{"../victim", "../../victim", "", "..", ".", "foo/bar", "name with space"}
	for _, bad := range cases {
		err := Uninstall(bad)
		if err == nil {
			t.Errorf("Uninstall(%q) returned nil, expected invalid-name error", bad)
			continue
		}
		if !strings.Contains(err.Error(), "invalid name") {
			t.Errorf("Uninstall(%q) err = %v, want \"invalid name\" wrapped", bad, err)
		}
	}
	// Sentinel must survive.
	if _, err := os.Stat(filepath.Join(victim, "sentinel")); err != nil {
		t.Fatalf("victim sentinel gone after refused uninstall: %v", err)
	}
}

// TestUninstallMissingIsNoOp confirms uninstalling a name that
// doesn't exist on disk returns nil, not an error. (CLI code relies
// on this being idempotent for cleanup paths.)
func TestUninstallMissingIsNoOp(t *testing.T) {
	withTempFureHome(t)
	if err := Uninstall("not-installed"); err != nil {
		t.Errorf("Uninstall of missing sandbox should be nil, got %v", err)
	}
}

// TestListEmpty confirms List returns (nil, nil) when no sandboxes
// exist — the CLI uses an empty slice plus no error to mean "show
// the 'nothing installed' message".
func TestListEmpty(t *testing.T) {
	withTempFureHome(t)
	names, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(names) != 0 {
		t.Errorf("List on empty store: got %v, want []", names)
	}
}

// TestSaveAndLoadMetadata exercises the pure persistence path without
// bwrap. Build a metadata struct, save it, load it back, and verify
// every field round-trips through the fure.json on disk.
func TestSaveAndLoadMetadata(t *testing.T) {
	withTempFureHome(t)
	name := "testpkg"
	if err := os.MkdirAll(paths.SandboxDir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	want := Metadata{
		Name:         name,
		Source:       "https://example.com/install.sh",
		InstalledAt:  now,
		ScriptSHA256: "deadbeef",
		Entry:        "/opt/testpkg/bin/testpkg",
		InstallRC:    0,
		NetDefault:   "share",
	}
	if err := saveMetadata(name, want); err != nil {
		t.Fatalf("saveMetadata: %v", err)
	}
	got, err := loadMetadata(name)
	if err != nil {
		t.Fatalf("loadMetadata: %v", err)
	}
	if got.Name != want.Name || got.Source != want.Source ||
		!got.InstalledAt.Equal(want.InstalledAt) ||
		got.ScriptSHA256 != want.ScriptSHA256 ||
		got.Entry != want.Entry || got.InstallRC != want.InstallRC ||
		got.NetDefault != want.NetDefault {
		t.Errorf("metadata round-trip mismatch:\n got %+v\nwant %+v", *got, want)
	}
}

// TestLoadMetadataRejectsInvalidName belts-and-braces: loadMetadata
// must not even attempt to open a path with a traversal name.
func TestLoadMetadataRejectsInvalidName(t *testing.T) {
	withTempFureHome(t)
	_, err := loadMetadata("../etc")
	if err == nil || !strings.Contains(err.Error(), "invalid name") {
		t.Errorf("loadMetadata err = %v, want invalid-name error", err)
	}
	// Specifically NOT an os.ReadFile error — the validation must
	// bail BEFORE the file open.
	if errors.Is(err, os.ErrNotExist) {
		t.Errorf("loadMetadata reached disk before name validation; err = %v", err)
	}
}

// TestInstallNonzeroScriptReturnsErrorPreservingSandbox is the regression
// for `fure sandbox install` exiting 0 when the install script failed.
// A fake bwrap lets us exercise the exit-code path without bubblewrap or
// user namespaces: the metadata must still be written with the script's
// exit code, and Install must return an error so the CLI exits nonzero.
func TestInstallNonzeroScriptReturnsErrorPreservingSandbox(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh not available")
	}
	withTempFureHome(t)
	bin := t.TempDir()
	bwrap := filepath.Join(bin, "bwrap")
	if err := os.WriteFile(bwrap, []byte("#!/bin/sh\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	script := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	err := Install(InstallOpts{
		Name: "sbx", File: script, Shell: "/bin/sh", Yes: true,
		Stdout: &out, Stderr: &errBuf, Stdin: strings.NewReader(""),
	})
	if err == nil {
		t.Fatalf("Install returned nil for a script that exited 7; stdout=%s stderr=%s", out.String(), errBuf.String())
	}
	if !strings.Contains(err.Error(), "exited with status 7") {
		t.Errorf("error = %v, want mention of status 7", err)
	}
	if !strings.Contains(errBuf.String(), "install script exited 7") {
		t.Errorf("stderr missing exit status warning:\n%s", errBuf.String())
	}
	md, loadErr := Load("sbx")
	if loadErr != nil {
		t.Fatalf("sandbox metadata not preserved after failed install: %v", loadErr)
	}
	if md.InstallRC != 7 {
		t.Errorf("metadata InstallRC = %d, want 7", md.InstallRC)
	}
}

func TestValidateNetRejectsUnknownPolicy(t *testing.T) {
	for _, bad := range []string{"non", "isolated", "NONE", "share "} {
		if err := validateNet(bad); err == nil {
			t.Errorf("validateNet(%q) = nil, want error", bad)
		}
	}
	for _, good := range []string{"", "none", "share"} {
		if err := validateNet(good); err != nil {
			t.Errorf("validateNet(%q) = %v", good, err)
		}
	}
}

func TestRunRejectsInvalidStoredNetPolicy(t *testing.T) {
	withTempFureHome(t)
	name := "badnet"
	if err := os.MkdirAll(paths.SandboxDir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := saveMetadata(name, Metadata{
		Name: name, InstalledAt: time.Now().UTC(), NetDefault: "non",
	}); err != nil {
		t.Fatal(err)
	}
	// A fake bwrap lets Run get past LookPath; it must fail at net-policy
	// validation before exec'ing anything.
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "bwrap"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := Run(RunOpts{Name: name, Entry: "/bin/true"})
	if err == nil || !strings.Contains(err.Error(), "invalid --net policy") {
		t.Fatalf("Run with invalid stored net = %v, want net policy error", err)
	}
}

func TestSaveMetadataReplacesSymlinkAtomically(t *testing.T) {
	withTempFureHome(t)
	name := "atomicmd"
	if err := os.MkdirAll(paths.SandboxDir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	mdPath := filepath.Join(paths.SandboxDir(name), "fure.json")
	if err := os.Symlink(victim, mdPath); err != nil {
		t.Fatal(err)
	}
	if err := saveMetadata(name, Metadata{
		Name: name, InstalledAt: time.Now().UTC(), NetDefault: "none",
	}); err != nil {
		t.Fatalf("saveMetadata: %v", err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "secret" {
		t.Fatalf("saveMetadata followed symlink and clobbered victim: %q, %v", b, err)
	}
	st, err := os.Lstat(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		t.Fatalf("metadata path is not a regular file after atomic save: %v", st.Mode())
	}
	if _, err := loadMetadata(name); err != nil {
		t.Fatalf("loadMetadata after save: %v", err)
	}
}

func TestInstallFetchFailurePreservesExistingSandbox(t *testing.T) {
	withTempFureHome(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "bwrap"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	name := "keepme"
	oldDir := paths.SandboxDir(name)
	if err := os.MkdirAll(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(oldDir, "sentinel")
	if err := os.WriteFile(sentinel, []byte("working"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveMetadata(name, Metadata{Name: name, InstalledAt: time.Now().UTC(), ScriptSHA256: "oldhash", NetDefault: "none"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()
	var out, errBuf bytes.Buffer
	err := Install(InstallOpts{Name: name, URL: srv.URL, Stdout: &out, Stderr: &errBuf})
	if err == nil {
		t.Fatal("Install succeeded despite fetch failure")
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "working" {
		t.Fatalf("existing sandbox data was destroyed by failed fetch: %q, %v", b, err)
	}
	md, err := Load(name)
	if err != nil {
		t.Fatal(err)
	}
	if md.ScriptSHA256 != "oldhash" {
		t.Fatalf("old metadata replaced after failed fetch: %q", md.ScriptSHA256)
	}
}

func TestInstallFailedReplacementPreservesExistingSandbox(t *testing.T) {
	withTempFureHome(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "bwrap"), []byte("#!/bin/sh\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	name := "replaceme"
	oldDir := paths.SandboxDir(name)
	if err := os.MkdirAll(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(oldDir, "home", "marker")
	if err := os.MkdirAll(filepath.Dir(sentinel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentinel, []byte("old-version"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveMetadata(name, Metadata{Name: name, InstalledAt: time.Now().UTC(), ScriptSHA256: "oldhash", NetDefault: "none"}); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	err := Install(InstallOpts{Name: name, File: script, Shell: "/bin/sh", Stdout: &out, Stderr: &errBuf})
	if err == nil || !strings.Contains(err.Error(), "status 7") {
		t.Fatalf("Install error = %v, want status 7", err)
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "old-version" {
		t.Fatalf("existing sandbox overwritten by failed replacement: %q, %v", b, err)
	}
	md, err := Load(name)
	if err != nil {
		t.Fatal(err)
	}
	if md.ScriptSHA256 != "oldhash" || md.InstallRC != 0 {
		t.Fatalf("old metadata replaced by failed install: %+v", md)
	}
}

func TestSandboxEnvironmentSanitized(t *testing.T) {
	withTempFureHome(t)
	bin := t.TempDir()
	argsOut := filepath.Join(t.TempDir(), "args")
	envOut := filepath.Join(t.TempDir(), "env")
	bwrapBody := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > '%s'\nenv > '%s'\nexit 0\n", argsOut, envOut)
	if err := os.WriteFile(filepath.Join(bin, "bwrap"), []byte(bwrapBody), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FURE_TEST_HOST_SECRET", "super-secret-token")
	script := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if err := Install(InstallOpts{Name: "envtest", File: script, Shell: "/bin/sh", Stdout: &out, Stderr: &errBuf}); err != nil {
		t.Fatalf("Install: %v\n%s", err, errBuf.String())
	}
	envBytes, err := os.ReadFile(envOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(envBytes), "super-secret-token") {
		t.Fatalf("host secret leaked into sandbox environment:\n%s", envBytes)
	}
	argsBytes, err := os.ReadFile(argsOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(argsBytes), "--clearenv") {
		t.Fatalf("bwrap args missing --clearenv:\n%s", argsBytes)
	}
	if err := os.Remove(envOut); err != nil {
		t.Fatal(err)
	}
	if err := Run(RunOpts{Name: "envtest", Entry: "/bin/true", Stdout: &out, Stderr: &errBuf}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	envBytes, err = os.ReadFile(envOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(envBytes), "super-secret-token") {
		t.Fatalf("host secret leaked into sandbox run environment:\n%s", envBytes)
	}
}
