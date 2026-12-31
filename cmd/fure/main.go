package main

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/l1c7/fure/internal/cli"
	"github.com/l1c7/fure/internal/installer"
)

// version is the string reported by `fure version` / `fure --version`.
// Precedence, highest first:
//  1. -ldflags "-X main.version=<x>" at build time (release builds).
//  2. The module version baked in by `go install .../cmd/fure@vX.Y.Z`
//     OR by `go build` at a semver-tagged commit. Go appends `+dirty`
//     here when the tree has uncommitted changes; we preserve that.
//  3. "<defaultDevVersion> (<short-sha>[-dirty])" when built from a
//     checkout that's ahead of the latest tag (bi.Main.Version is a
//     pseudo-version or "(devel)").
//  4. Bare "<defaultDevVersion>" when no VCS info is available.
//
// defaultDevVersion tracks the latest released tag. Bump it right
// after you cut a new tag (`git tag -a vX.Y.Z` → bump this to
// "X.Y.Z"). Builds past the tag still print this base + a sha,
// so users see "0.6.0 (abc1234)" and know the dev build is based
// on 0.6.0 plus extra commits.
var (
	defaultDevVersion = "0.6.1"
	version           = ""
)

func init() {
	if version != "" {
		return // -ldflags set it; use verbatim.
	}
	bi, ok := debug.ReadBuildInfo()
	mv := ""
	if ok {
		mv = bi.Main.Version
	}
	// A real semver-tagged version from Go's buildinfo looks like
	// "v0.6.0" or "v0.6.0+dirty". A pseudo-version embeds a 14-digit
	// timestamp between two dashes, e.g.
	// "v0.6.1-0.20261231085726-21d12787c23e" — unhelpful to show
	// verbatim, so we fall back to defaultDevVersion + sha below.
	if mv != "" && mv != "(devel)" && !isPseudoVersion(mv) {
		version = strings.TrimPrefix(mv, "v")
		return
	}
	version = defaultDevVersion
	if !ok {
		return
	}
	var sha string
	dirty := false
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) >= 7 {
				sha = s.Value[:7]
			}
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if sha == "" {
		return
	}
	suf := sha
	if dirty {
		suf += "-dirty"
	}
	version += " (" + suf + ")"
}

// isPseudoVersion reports whether v is a Go module pseudo-version,
// i.e. contains a 14-digit YYYYMMDDHHMMSS timestamp anywhere in the
// string. Pseudo-versions look like "v0.6.1-0.20261231085726-sha12"
// — ugly to show verbatim; they signal "untagged, ahead of latest tag".
func isPseudoVersion(v string) bool {
	run := 0
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			run++
			if run >= 14 {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

func main() {
	args := os.Args[1:]
	// Only intercept --version at the very top; anywhere else and it
	// belongs to a subcommand's args (e.g. `fure sandbox run uv --version`
	// means "pass --version to uv", not "print fure's version").
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-version") {
		fmt.Println("fure", version)
		return
	}
	cli.SetVersion(version)
	installer.SetUserAgent(version)
	if err := cli.Run(args); err != nil {
		fmt.Fprintln(os.Stderr, "fure:", err)
		os.Exit(1)
	}
}
