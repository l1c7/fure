package cli

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func requireDryRunBwrap(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	if err := exec.Command("bwrap", "--ro-bind", "/", "/", "--", "true").Run(); err != nil {
		t.Skipf("bwrap not usable in this environment: %v", err)
	}
}

// TestDryRunNetworkIsolated proves the dryrun sandbox has no network
// namespace: a script trying to connect to a local TCP listener must
// fail. Without --unshare-net the connection succeeds and the script
// exits 42.
func TestDryRunNetworkIsolated(t *testing.T) {
	requireDryRunBwrap(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	script := filepath.Join(t.TempDir(), "install.sh")
	body := "#!/bin/bash\n" +
		"if (echo > /dev/tcp/127.0.0.1/" + itoa(addr.Port) + ") 2>/dev/null; then\n" +
		"  echo NETWORK_OPEN >&2\n" +
		"  exit 42\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() error {
		return cmdDryRunImpl([]string{"netcheck", "--from", script, "--timeout", "15s"})
	})
	if !strings.Contains(out, "script rc 0") {
		t.Fatalf("expected sandboxed script to fail network connection (rc 0):\n%s", out)
	}
	if strings.Contains(out, "NETWORK_OPEN") {
		t.Fatalf("script reached network from inside dryrun sandbox:\n%s", out)
	}
}

// TestDryRunShellInjection checks that --shell is passed as a positional
// argument to the wrapper rather than interpolated into /bin/sh source.
func TestDryRunShellInjection(t *testing.T) {
	requireDryRunBwrap(t)
	script := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	injected := "bash; touch /tmp/shell-injected"
	out := captureStdout(t, func() error {
		return cmdDryRunImpl([]string{"shellcheck", "--from", script, "--shell", injected, "--keep", "--timeout", "15s"})
	})
	const marker = "(sandbox left at "
	i := strings.Index(out, marker)
	if i < 0 {
		t.Skipf("dryrun left no sandbox (bwrap unavailable?):\n%s", out)
	}
	rest := out[i+len(marker):]
	if j := strings.Index(rest, " "); j >= 0 {
		rest = rest[:j]
	}
	sandbox := strings.TrimSpace(rest)
	t.Cleanup(func() { _ = os.RemoveAll(sandbox) })
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "shell-injected") &&
			(strings.HasPrefix(trimmed, "f ") || strings.HasPrefix(trimmed, "d ") || strings.HasPrefix(trimmed, "l ")) {
			t.Fatalf("--shell was interpreted by /bin/sh (injected file listed: %q)\n%s", trimmed, out)
		}
	}
	if _, err := os.Stat(filepath.Join(sandbox, "report", "injected")); err == nil {
		t.Fatalf("--shell created host report/injected\n%s", out)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// TestDryRunHostReportNotExposedToScript checks that the sandbox never
// gets a writable bind of the host report directory: a script that plants
// symlinks under /out cannot make the host follow them or leak a host file.
func TestDryRunHostReportNotExposedToScript(t *testing.T) {
	requireDryRunBwrap(t)
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("TOP_SECRET_HOST_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "install.sh")
	body := "#!/bin/bash\n" +
		"mkdir -p /out\n" +
		"ln -sf '" + victim + "' /out/touched\n" +
		"ln -sf '" + victim + "' /out/stderr.log\n" +
		"ln -sf '" + victim + "' /out/rc\n" +
		"echo HELLO_FROM_DRYRUN_STDERR >&2\n" +
		"echo made > /tmp/dryrun-created-file\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() error {
		return cmdDryRunImpl([]string{"symlinkcheck", "--from", script, "--timeout", "15s"})
	})
	if strings.Contains(out, "TOP_SECRET_HOST_DATA") {
		t.Fatalf("host file content leaked through report symlink:\n%s", out)
	}
	if !strings.Contains(out, "HELLO_FROM_DRYRUN_STDERR") {
		t.Errorf("wrapper did not relay script stderr:\n%s", out)
	}
	if !strings.Contains(out, "script rc 0") {
		t.Errorf("dryrun did not report rc 0:\n%s", out)
	}
	if !strings.Contains(out, "dryrun-created-file") {
		t.Errorf("dryrun did not report created file:\n%s", out)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "TOP_SECRET_HOST_DATA" {
		t.Fatalf("host victim changed: %q err=%v", b, err)
	}
}

func TestDryRunDoesNotInheritHostEnv(t *testing.T) {
	requireDryRunBwrap(t)
	t.Setenv("FURE_TEST_HOST_SECRET", "top-secret-value")
	script := filepath.Join(t.TempDir(), "install.sh")
	body := "#!/bin/bash\n" +
		"if [ -n \"$FURE_TEST_HOST_SECRET\" ]; then\n" +
		"  touch /tmp/env-leaked\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() error {
		return cmdDryRunImpl([]string{"envcheck", "--from", script, "--timeout", "15s"})
	})
	if strings.Contains(out, "env-leaked") {
		t.Fatalf("sandboxed script inherited host environment variable:\n%s", out)
	}
	if !strings.Contains(out, "script rc 0") {
		t.Fatalf("dryrun did not complete normally:\n%s", out)
	}
}
