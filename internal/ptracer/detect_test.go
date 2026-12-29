//go:build linux && amd64

package ptracer

import "testing"

func TestSideEffectBinary(t *testing.T) {
	hits := map[string]string{
		"modprobe":           "modprobe",
		"/sbin/modprobe":     "modprobe",
		"/usr/sbin/iptables": "iptables",
		"useradd":            "useradd",
		"systemctl":          "systemctl",
	}
	for in, want := range hits {
		if got := sideEffectBinary(in); got != want {
			t.Errorf("sideEffectBinary(%q): got %q, want %q", in, got, want)
		}
	}
	for _, miss := range []string{
		"bash", "/bin/ls", "curl", "/usr/local/bin/foo",
	} {
		if got := sideEffectBinary(miss); got != "" {
			t.Errorf("sideEffectBinary(%q): expected empty, got %q", miss, got)
		}
	}
}

func TestIsTracerProbe(t *testing.T) {
	yes := []string{
		"/proc/self/status",
		"/proc/1/status",
		"/proc/12345/status",
	}
	no := []string{
		"/proc/self/stat",         // different file
		"/proc/cmdline",           // not per-pid status
		"/proc/self/status/extra", // deeper
		"/proc/foo/status",        // non-numeric
		"/etc/passwd",
		"",
	}
	for _, p := range yes {
		if !isTracerProbe(p) {
			t.Errorf("isTracerProbe(%q) = false, want true", p)
		}
	}
	for _, p := range no {
		if isTracerProbe(p) {
			t.Errorf("isTracerProbe(%q) = true, want false", p)
		}
	}
}
