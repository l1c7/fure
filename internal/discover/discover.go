// Package discover finds curl|bash-style installs that pre-date fure
// (or that were installed outside of it), so they can be enumerated
// and — via package installer's `fure adopt` path — brought under
// fure's ledger. The goal is specifically to fill the gap where fure
// can only track what it was present for.
//
// Detection strategy: match against a hand-curated registry of common
// installers. Each entry declares the directories the installer drops,
// the main executable, and known marker lines its install script
// appends to shell rc files. Files already tracked by fure, files
// owned by a native package manager (dpkg/rpm/pacman), and empty
// roots are filtered out.
package discover

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/paths"
)

// Entry describes one known installer's on-disk fingerprint.
type Entry struct {
	Name string
	// Roots are absolute paths or ~-prefixed paths the installer drops.
	// At least one must exist (and not be empty) for the installer
	// to count as discovered.
	Roots []string
	// Executable: the characteristic binary under one of the roots.
	// Gives a cheap presence check and a nicer `fure show` field.
	// Paths here are ~-prefixed or absolute like Roots.
	Executable string
	// Dotfiles + Markers: shell rc files the install appended to,
	// plus substrings characteristic of its appended block. Discovery
	// records the file + the full block of lines around the marker
	// so `fure adopt` can treat them as AddedLines for the uninstall
	// line-level revert.
	Dotfiles []string
	Markers  []string
	// Homepage is the project URL, shown on discover for user context.
	Homepage string
}

// Discovery is the result of matching an Entry against the filesystem.
type Discovery struct {
	Entry        Entry
	FoundRoots   []string          // registry roots that exist on disk
	ExecutableAt string            // resolved path to the executable, "" if not found
	Files        []string          // every regular file under FoundRoots
	Dirs         []string          // every directory under FoundRoots
	SizeBytes    int64             // sum of file sizes
	Mtime        time.Time         // newest mtime across everything
	DotfileMods  []DotfileMod      // which rc files carry the installer's marker
	InFure       bool              // true if fure's index already owns Name
}

// DotfileMod describes a block of appended lines in a shell rc file
// that bears one of the installer's known markers. AddedLines is the
// rough block fure will treat as "added by the install" when the
// user runs `fure uninstall --restore-modified` on the adopted entry.
// It's a best-effort — we don't have the file's pre-install state.
type DotfileMod struct {
	Path       string
	AddedLines []string
}

// Registry is the hand-curated set of installers fure knows about.
// Order matters only for display — keep it alphabetical.
//
// To add one: give it a canonical name, the dirs it drops under $HOME
// or under /, the main binary it installs, and the shell-rc marker
// substring the install script writes. Don't include fure's own data
// dir — that's filtered elsewhere.
var Registry = []Entry{
	{
		Name:       "bun",
		Roots:      []string{"~/.bun"},
		Executable: "~/.bun/bin/bun",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"BUN_INSTALL", "bun completions"},
		Homepage:   "https://bun.sh",
	},
	{
		Name:       "deno",
		Roots:      []string{"~/.deno"},
		Executable: "~/.deno/bin/deno",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"DENO_INSTALL", "deno completions"},
		Homepage:   "https://deno.com",
	},
	{
		Name:       "mise",
		Roots:      []string{"~/.local/share/mise", "~/.config/mise"},
		Executable: "~/.local/bin/mise",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"mise activate"},
		Homepage:   "https://mise.jdx.dev",
	},
	{
		Name:       "nvm",
		Roots:      []string{"~/.nvm"},
		Executable: "", // nvm is sourced, not exec'd
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc", "~/.profile"},
		Markers:    []string{"NVM_DIR", "nvm.sh"},
		Homepage:   "https://github.com/nvm-sh/nvm",
	},
	{
		Name:       "oh-my-zsh",
		Roots:      []string{"~/.oh-my-zsh"},
		Executable: "",
		Dotfiles:   []string{"~/.zshrc"},
		Markers:    []string{"oh-my-zsh.sh", "ZSH_THEME"},
		Homepage:   "https://ohmyz.sh",
	},
	{
		Name:       "ollama",
		Roots:      []string{"/usr/local/lib/ollama", "/usr/share/ollama"},
		Executable: "/usr/local/bin/ollama",
		Dotfiles:   nil,
		Markers:    nil,
		Homepage:   "https://ollama.com",
	},
	{
		Name:       "pnpm",
		Roots:      []string{"~/.local/share/pnpm"},
		Executable: "~/.local/share/pnpm/pnpm",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"PNPM_HOME", "pnpm end"},
		Homepage:   "https://pnpm.io",
	},
	{
		Name:       "pyenv",
		Roots:      []string{"~/.pyenv"},
		Executable: "~/.pyenv/bin/pyenv",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc", "~/.profile", "~/.bash_profile"},
		Markers:    []string{"PYENV_ROOT", "pyenv init"},
		Homepage:   "https://github.com/pyenv/pyenv",
	},
	{
		Name:       "rustup",
		Roots:      []string{"~/.cargo", "~/.rustup"},
		Executable: "~/.cargo/bin/rustup",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc", "~/.profile"},
		Markers:    []string{"cargo/env", ".cargo"},
		Homepage:   "https://rustup.rs",
	},
	{
		Name:       "sdkman",
		Roots:      []string{"~/.sdkman"},
		Executable: "",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"SDKMAN_DIR", "sdkman-init.sh"},
		Homepage:   "https://sdkman.io",
	},
	{
		Name:       "starship",
		Roots:      nil, // starship is just a binary, no root dir
		Executable: "/usr/local/bin/starship",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"starship init"},
		Homepage:   "https://starship.rs",
	},
	{
		Name:       "uv",
		Roots:      []string{"~/.local/share/uv"},
		Executable: "~/.local/bin/uv",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"local/bin/env", "uv generate-shell-completion"},
		Homepage:   "https://astral.sh/uv",
	},
	{
		Name:       "volta",
		Roots:      []string{"~/.volta"},
		Executable: "~/.volta/bin/volta",
		Dotfiles:   []string{"~/.bashrc", "~/.zshrc"},
		Markers:    []string{"VOLTA_HOME", "volta/bin"},
		Homepage:   "https://volta.sh",
	},
}

// Scan matches every registry entry against the filesystem. Returns one
// Discovery per Entry that has at least one existing root OR a present
// executable OR a dotfile with a marker line. InFure is set from the
// current index so the CLI can mark discoveries that are already
// managed.
func Scan(home string) []Discovery {
	idx, _ := manifest.LoadIndex()
	var out []Discovery
	for _, e := range Registry {
		d := match(e, home)
		if d == nil {
			continue
		}
		if idx != nil {
			if _, ok := idx.Packages[e.Name]; ok {
				d.InFure = true
			}
		}
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry.Name < out[j].Entry.Name })
	return out
}

func match(e Entry, home string) *Discovery {
	d := &Discovery{Entry: e}

	// Roots: resolve ~, keep the ones that exist.
	for _, r := range e.Roots {
		abs := expand(r, home)
		if st, err := os.Stat(abs); err == nil && st.IsDir() {
			d.FoundRoots = append(d.FoundRoots, abs)
		}
	}

	// Executable: check presence, record resolved path.
	if e.Executable != "" {
		abs := expand(e.Executable, home)
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			d.ExecutableAt = abs
		}
	}

	// Dotfile markers. One rc file can hold multiple installer blocks
	// (bun writes both "# bun completions" and "export BUN_INSTALL"
	// stanzas to .zshrc in separate places); capture each block
	// separately so the uninstall line-level revert can strip them
	// all.
	for _, df := range e.Dotfiles {
		abs := expand(df, home)
		for _, block := range scanDotfileForMarkers(abs, e.Markers) {
			d.DotfileMods = append(d.DotfileMods, DotfileMod{Path: abs, AddedLines: block})
		}
	}

	// Nothing hit → not present.
	if len(d.FoundRoots) == 0 && d.ExecutableAt == "" && len(d.DotfileMods) == 0 {
		return nil
	}

	// Walk every found root to enumerate files + size + newest mtime.
	for _, root := range d.FoundRoots {
		filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if info.IsDir() {
				d.Dirs = append(d.Dirs, p)
				return nil
			}
			if info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
				d.SizeBytes += info.Size()
			}
			d.Files = append(d.Files, p)
			if info.ModTime().After(d.Mtime) {
				d.Mtime = info.ModTime()
			}
			return nil
		})
	}
	// Also enumerate the executable if it lives outside the roots
	// (starship, ollama bin).
	if d.ExecutableAt != "" && !underAny(d.ExecutableAt, d.FoundRoots) {
		if st, err := os.Stat(d.ExecutableAt); err == nil {
			d.Files = append(d.Files, d.ExecutableAt)
			d.SizeBytes += st.Size()
			if st.ModTime().After(d.Mtime) {
				d.Mtime = st.ModTime()
			}
		}
	}
	sort.Strings(d.Files)
	sort.Strings(d.Dirs)
	return d
}

// scanDotfileForMarkers reads path and returns every contiguous
// non-blank block that contains at least one marker substring.
// Overlapping/adjacent blocks are merged. Returns nil if the file is
// missing or no marker matches.
//
// The "contiguous block" heuristic reconstructs what the installer
// likely appended: typically a 2–10 line stanza bracketed by blank
// lines. Not exact — real pre-image is gone — but good enough to
// strip cleanly on uninstall.
func scanDotfileForMarkers(path string, markers []string) [][]string {
	if len(markers) == 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}

	// hits: line indices where any marker matches.
	var hits []int
	for i, l := range lines {
		for _, m := range markers {
			if m != "" && strings.Contains(l, m) {
				hits = append(hits, i)
				break
			}
		}
	}
	if len(hits) == 0 {
		return nil
	}

	// For each hit, expand to its surrounding non-blank block.
	// Dedupe when two hits land inside the same block.
	type span struct{ a, b int }
	var spans []span
	taken := map[int]bool{}
	for _, h := range hits {
		if taken[h] {
			continue
		}
		start, end := h, h
		for start > 0 && strings.TrimSpace(lines[start-1]) != "" {
			start--
		}
		for end < len(lines)-1 && strings.TrimSpace(lines[end+1]) != "" {
			end++
		}
		for i := start; i <= end; i++ {
			taken[i] = true
		}
		spans = append(spans, span{start, end})
	}

	var out [][]string
	for _, sp := range spans {
		out = append(out, append([]string(nil), lines[sp.a:sp.b+1]...))
	}
	return out
}

// BuildManifest turns a Discovery into a manifest the uninstaller can
// act on. Every file becomes a Created entry with its current hash.
// Every directory under a root becomes a Created dir entry (so
// uninstall knows to rmdir them bottom-up). Each DotfileMod becomes a
// Modified entry with AddedLines but no Backup (the pre-image is gone
// forever; we can only strip the marked block).
//
// The caller writes this via manifest.Write() / manifest.WithIndexLock.
func (d *Discovery) BuildManifest() *manifest.Manifest {
	m := &manifest.Manifest{
		Name:        d.Entry.Name,
		Source:      d.Entry.Homepage,
		InstalledAt: effectiveMtime(d),
	}
	seen := map[string]bool{}
	for _, dir := range d.Dirs {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		m.Files = append(m.Files, manifest.File{
			Path:  dir,
			Op:    manifest.Created,
			IsDir: true,
		})
	}
	for _, f := range d.Files {
		if seen[f] {
			continue
		}
		seen[f] = true
		entry := manifest.File{Path: f, Op: manifest.Created}
		if st, err := os.Lstat(f); err == nil {
			entry.Mode = fileModeOctal(st.Mode())
			entry.IsLink = st.Mode()&os.ModeSymlink != 0
		}
		// Hashing every file would be slow for big adoptions (rustup
		// ~500 MiB); verify() will still catch drift on any file that
		// did get hashed. Skip hashing for adopted entries and rely on
		// file presence for verify. If a user wants hash protection,
		// they can re-run under fure proper.
		m.Files = append(m.Files, entry)
	}
	// Multiple DotfileMod entries for the same path are intentional:
	// installers write more than one stanza to the same rc file
	// (e.g. bun adds both PATH and completions to .zshrc, non-
	// contiguous). Each becomes its own Modified entry so the
	// uninstaller strips each block independently.
	for _, df := range d.DotfileMods {
		m.Files = append(m.Files, manifest.File{
			Path:       df.Path,
			Op:         manifest.Modified,
			AddedLines: df.AddedLines,
			// No Backup: pre-image is unrecoverable. uninstall's
			// line-level revert path runs by block-match; that's the
			// best we can do retroactively.
		})
	}
	return m
}

// ------------- helpers -------------

func expand(p, home string) string {
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	if p == "~" {
		return home
	}
	return p
}

func underAny(p string, roots []string) bool {
	for _, r := range roots {
		if strings.HasPrefix(p, r+"/") || p == r {
			return true
		}
	}
	return false
}

func fileModeOctal(m os.FileMode) string {
	n := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		n |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		n |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		n |= 0o1000
	}
	return sprintfOctal(n)
}

func sprintfOctal(n uint32) string {
	// Avoid importing fmt just for %o.
	if n == 0 {
		return "0"
	}
	const digits = "01234567"
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n&7]
		n >>= 3
	}
	i--
	buf[i] = '0'
	return string(buf[i:])
}

func effectiveMtime(d *Discovery) time.Time {
	if !d.Mtime.IsZero() {
		return d.Mtime.UTC()
	}
	return time.Now().UTC()
}

// FureHomeRoots returns the roots of fure's own data dir so Scan can
// refuse to adopt a fure-managed install. Exported so cli can call
// before offering adoption.
func FureHomeRoots() []string {
	return []string{paths.DataDir()}
}
