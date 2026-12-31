package cli

import (
	"strings"
	"testing"
)

// TestRunUnknownCommand covers the default branch of the top-level
// dispatcher — a typo at the command position returns a clean error
// rather than panicking or executing something adjacent.
func TestRunUnknownCommand(t *testing.T) {
	err := Run([]string{"instalp"})
	if err == nil {
		t.Fatal("Run([instalp]) returned nil; expected unknown-command error")
	}
	if !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("err = %v, want unknown-command error", err)
	}
}

// TestRunHelpAndEmpty confirms the "show usage" paths return nil
// instead of errors. The CLI uses exit-code 0 for these.
func TestRunHelpAndEmpty(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"-h"}} {
		if err := Run(args); err != nil {
			t.Errorf("Run(%v) err = %v, want nil", args, err)
		}
	}
}

// TestRunVersion proves `fure version`, `fure --version`, and
// `fure -version` all route to the version print path and return
// without a subcommand being dispatched. A regression here would
// mean the version flag got intercepted at the wrong argv position
// (the exact bug the earlier "sandbox run uv --version" fix
// addressed — version must ONLY fire at args[0]).
func TestRunVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-version"}} {
		if err := Run(args); err != nil {
			t.Errorf("Run(%v) err = %v, want nil", args, err)
		}
	}
}

// TestRunRejectsTraversalNames is the CLI-level regression test for
// the P0 "fure sandbox uninstall ../../victim" attack. Every command
// that takes a name positional must bounce invalid names BEFORE any
// filesystem op runs. We assert on the error wrap format since
// users and tooling grep for "invalid name".
func TestRunRejectsTraversalNames(t *testing.T) {
	cases := [][]string{
		{"uninstall", "../../victim"},
		{"sandbox", "uninstall", "../../victim"},
		{"adopt", "../../victim"},
		{"upgrade", "../../victim"},
	}
	for _, args := range cases {
		err := Run(args)
		if err == nil {
			t.Errorf("Run(%v) returned nil; expected invalid-name error", args)
			continue
		}
		if !strings.Contains(err.Error(), "invalid name") {
			t.Errorf("Run(%v) err = %v, want \"invalid name\" wrapped", args, err)
		}
	}
}

// TestRunInstallRejectsBadName covers the install path specifically.
// install has a bunch of flag parsing in front of the name check; we
// make sure the validation still fires regardless of how flags are
// positioned.
func TestRunInstallRejectsBadName(t *testing.T) {
	cases := [][]string{
		{"install", "../bad", "--from", "/nonexistent"},
		{"install", "name with space", "--from", "/nonexistent"},
		{"install", ".hidden", "--from", "/nonexistent"},
	}
	for _, args := range cases {
		err := Run(args)
		if err == nil {
			t.Errorf("Run(%v) returned nil; expected invalid-name error", args)
			continue
		}
		if !strings.Contains(err.Error(), "invalid name") {
			t.Errorf("Run(%v) err = %v, want invalid-name error", args, err)
		}
	}
}

// TestRunSandboxRunRejectsBadName specifically covers cmdSandboxRun —
// it has a hand-rolled argv parser (not the generic flag splitter) so
// the name-validation wiring there is a separate code path.
func TestRunSandboxRunRejectsBadName(t *testing.T) {
	err := Run([]string{"sandbox", "run", "../../etc"})
	if err == nil {
		t.Fatal("expected invalid-name error")
	}
	if !strings.Contains(err.Error(), "invalid name") {
		t.Errorf("err = %v, want invalid-name error", err)
	}
}
