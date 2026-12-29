// Package parser consumes strace -f output a line at a time and emits
// file-touch events with absolute paths.
//
// Scope: only "complete" syscall lines are parsed. Lines containing
// "<unfinished" or "resumed>" are skipped. Missing a small number of events
// on heavy IO installs is acceptable for v1.
package parser

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type Op string

const (
	// Open-for-write semantics, as fine-grained as strace lets us see:
	OpCreateTrunc  Op = "CREATE_TRUNC"  // O_CREAT | O_TRUNC (overwrite/replace)
	OpCreateAppend Op = "CREATE_APPEND" // O_CREAT without O_TRUNC (append or create-fresh)
	OpWrite        Op = "WRITE"         // write to an existing file (no O_CREAT)

	// "Clean" creation ops — no ambiguity about pre-existence:
	OpCreate    Op = "CREATE"      // creat() syscall
	OpMkdir     Op = "MKDIR"       // mkdir / mkdirat
	OpLinkDst   Op = "LINK_DST"    // destination side of link/symlink
	OpRenameDst Op = "RENAME_DST"  // destination side of rename

	OpRenameSrc Op = "RENAME_SRC"
	OpUnlink    Op = "UNLINK"
	OpChmod     Op = "CHMOD"
	OpTrunc     Op = "TRUNC"
)

type Event struct {
	Path string
	Op   Op
	PID  int
	Raw  string
}

// LINE_RE captures:
//   optional pid prefix in either "[pid N]" or "N " form
//   syscall name
//   the parenthesized arg blob
//   return value (or "?")
//   optional errno token
var lineRE = regexp.MustCompile(
	`^\s*(?:\[pid\s+(\d+)\]|(\d+))?\s*([a-zA-Z_][a-zA-Z0-9_]*)\((.*)\)\s*=\s*(-?\d+|\?)(?:\s+(E[A-Z0-9]+))?`,
)

var strRE = regexp.MustCompile(`^"((?:[^"\\]|\\.)*)"`)

// splitArgs splits a strace arg list on top-level commas, respecting strings
// and nested brackets.
func splitArgs(s string) []string {
	var out []string
	var buf strings.Builder
	depth := 0
	inStr := false
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			buf.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' && inStr {
			buf.WriteByte(c)
			esc = true
			continue
		}
		if c == '"' {
			inStr = !inStr
			buf.WriteByte(c)
			continue
		}
		if !inStr {
			switch c {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case ',':
				if depth == 0 {
					out = append(out, strings.TrimSpace(buf.String()))
					buf.Reset()
					continue
				}
			}
		}
		buf.WriteByte(c)
	}
	if buf.Len() > 0 {
		out = append(out, strings.TrimSpace(buf.String()))
	}
	return out
}

// parseString unquotes a strace string literal, handling \n \t \r \\ \"
// \xHH and \NNN (octal) escapes.
func parseString(tok string) (string, bool) {
	m := strRE.FindStringSubmatch(tok)
	if m == nil {
		return "", false
	}
	raw := m[1]
	var out strings.Builder
	for i := 0; i < len(raw); {
		c := raw[i]
		if c == '\\' && i+1 < len(raw) {
			n := raw[i+1]
			switch n {
			case 'n':
				out.WriteByte('\n')
				i += 2
				continue
			case 't':
				out.WriteByte('\t')
				i += 2
				continue
			case 'r':
				out.WriteByte('\r')
				i += 2
				continue
			case '\\':
				out.WriteByte('\\')
				i += 2
				continue
			case '"':
				out.WriteByte('"')
				i += 2
				continue
			case 'x':
				if i+3 < len(raw) {
					if v, err := strconv.ParseUint(raw[i+2:i+4], 16, 8); err == nil {
						out.WriteByte(byte(v))
						i += 4
						continue
					}
				}
			}
			if n >= '0' && n <= '7' && i+3 < len(raw) {
				if v, err := strconv.ParseUint(raw[i+1:i+4], 8, 8); err == nil {
					out.WriteByte(byte(v))
					i += 4
					continue
				}
			}
			out.WriteByte(n)
			i += 2
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.String(), true
}

// stripFDAnnotation handles tokens like `3</path/to/file>` from strace -y,
// returning just `3`. The annotation can still be read with annotatedPath.
func stripFDAnnotation(tok string) string {
	lt := strings.IndexByte(tok, '<')
	if lt != -1 && strings.HasSuffix(tok, ">") {
		return tok[:lt]
	}
	return tok
}

func annotatedPath(tok string) (string, bool) {
	lt := strings.IndexByte(tok, '<')
	if lt != -1 && strings.HasSuffix(tok, ">") {
		return tok[lt+1 : len(tok)-1], true
	}
	return "", false
}

var writeFlags = []string{"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}

func anyWriteFlag(flags string) bool {
	for _, f := range writeFlags {
		if strings.Contains(flags, f) {
			return true
		}
	}
	return false
}

// classifyOpen picks the op kind from an openat flags blob.
//
//	O_CREAT | O_TRUNC             -> CREATE_TRUNC  (replace semantics)
//	O_CREAT without O_TRUNC       -> CREATE_APPEND (append or create-fresh)
//	no O_CREAT, any write flag    -> WRITE         (modify existing)
func classifyOpen(flags string) Op {
	hasCreat := strings.Contains(flags, "O_CREAT")
	hasTrunc := strings.Contains(flags, "O_TRUNC")
	switch {
	case hasCreat && hasTrunc:
		return OpCreateTrunc
	case hasCreat:
		return OpCreateAppend
	default:
		return OpWrite
	}
}

// Parser keeps per-pid cwd state so relative paths can be resolved.
type Parser struct {
	cwdByPID   map[int]string
	initialCWD string
	rootPID    int
}

func New(initialCWD string) *Parser {
	if initialCWD == "" {
		initialCWD, _ = os.Getwd()
	}
	return &Parser{cwdByPID: map[int]string{}, initialCWD: initialCWD}
}

func (p *Parser) cwdOf(pid int) string {
	if v, ok := p.cwdByPID[pid]; ok {
		return v
	}
	return p.initialCWD
}

func (p *Parser) resolveRel(pid int, path string) string {
	if strings.HasPrefix(path, "/") {
		return filepath.Clean(path)
	}
	return filepath.Clean(filepath.Join(p.cwdOf(pid), path))
}

// resolveAt resolves a (dirfd, path) pair. For AT_FDCWD or an unknown dirfd
// token it falls back to the per-pid cwd; for an annotated dirfd (strace -y)
// it uses the annotation.
func (p *Parser) resolveAt(pid int, dirfdTok, pathTok string) (string, bool) {
	s, ok := parseString(pathTok)
	if !ok {
		return "", false
	}
	if strings.HasPrefix(s, "/") {
		return filepath.Clean(s), true
	}
	bare := stripFDAnnotation(dirfdTok)
	var base string
	if bare == "AT_FDCWD" {
		base = p.cwdOf(pid)
	} else if ann, ok := annotatedPath(dirfdTok); ok {
		base = ann
	} else {
		base = p.cwdOf(pid)
	}
	return filepath.Clean(filepath.Join(base, s)), true
}

// resolveAbs resolves a bare string-literal path token (no dirfd) against
// the process cwd.
func (p *Parser) resolveAbs(pid int, pathTok string) (string, bool) {
	s, ok := parseString(pathTok)
	if !ok {
		return "", false
	}
	if strings.HasPrefix(s, "/") {
		return filepath.Clean(s), true
	}
	return filepath.Clean(filepath.Join(p.cwdOf(pid), s)), true
}

// Feed consumes one strace line and appends any resulting events to out.
func (p *Parser) Feed(line string, out []Event) []Event {
	if strings.Contains(line, "<unfinished") || strings.Contains(line, "resumed>") {
		return out
	}
	m := lineRE.FindStringSubmatch(line)
	if m == nil {
		return out
	}
	pid := 0
	if m[1] != "" {
		pid, _ = strconv.Atoi(m[1])
	} else if m[2] != "" {
		pid, _ = strconv.Atoi(m[2])
	}
	if p.rootPID == 0 && pid != 0 {
		p.rootPID = pid
	}
	call := m[3]
	args := splitArgs(m[4])
	ret := m[5]
	errno := m[6]

	switch call {
	case "chdir":
		if ret == "0" && len(args) >= 1 {
			if s, ok := parseString(args[0]); ok {
				if !strings.HasPrefix(s, "/") {
					s = filepath.Join(p.cwdOf(pid), s)
				}
				p.cwdByPID[pid] = filepath.Clean(s)
			}
		}
		return out
	case "fchdir":
		if ret == "0" && len(args) >= 1 {
			if ann, ok := annotatedPath(args[0]); ok {
				p.cwdByPID[pid] = ann
			}
		}
		return out
	case "clone", "clone3", "fork", "vfork":
		if ret != "" && ret != "?" {
			if child, err := strconv.Atoi(ret); err == nil && child > 0 {
				p.cwdByPID[child] = p.cwdOf(pid)
			}
		}
		return out
	case "execve":
		return out
	}

	if errno != "" || ret == "-1" || ret == "?" {
		return out
	}

	switch call {
	case "openat", "openat2":
		if len(args) >= 3 && anyWriteFlag(args[2]) {
			if path, ok := p.resolveAt(pid, args[0], args[1]); ok {
				out = append(out, Event{Path: path, Op: classifyOpen(args[2]), PID: pid, Raw: line})
			}
		}
	case "open":
		if len(args) >= 2 && anyWriteFlag(args[1]) {
			if path, ok := p.resolveAbs(pid, args[0]); ok {
				out = append(out, Event{Path: path, Op: classifyOpen(args[1]), PID: pid, Raw: line})
			}
		}
	case "creat":
		if len(args) >= 1 {
			if path, ok := p.resolveAbs(pid, args[0]); ok {
				out = append(out, Event{Path: path, Op: OpCreate, PID: pid, Raw: line})
			}
		}
	case "renameat", "renameat2":
		if len(args) >= 4 {
			if src, ok := p.resolveAt(pid, args[0], args[1]); ok {
				out = append(out, Event{Path: src, Op: OpRenameSrc, PID: pid, Raw: line})
			}
			if dst, ok := p.resolveAt(pid, args[2], args[3]); ok {
				out = append(out, Event{Path: dst, Op: OpRenameDst, PID: pid, Raw: line})
			}
		}
	case "rename":
		if len(args) >= 2 {
			if src, ok := p.resolveAbs(pid, args[0]); ok {
				out = append(out, Event{Path: src, Op: OpRenameSrc, PID: pid, Raw: line})
			}
			if dst, ok := p.resolveAbs(pid, args[1]); ok {
				out = append(out, Event{Path: dst, Op: OpRenameDst, PID: pid, Raw: line})
			}
		}
	case "linkat":
		if len(args) >= 4 {
			if dst, ok := p.resolveAt(pid, args[2], args[3]); ok {
				out = append(out, Event{Path: dst, Op: OpLinkDst, PID: pid, Raw: line})
			}
		}
	case "symlinkat":
		if len(args) >= 3 {
			if dst, ok := p.resolveAt(pid, args[1], args[2]); ok {
				out = append(out, Event{Path: dst, Op: OpLinkDst, PID: pid, Raw: line})
			}
		}
	case "link":
		if len(args) >= 2 {
			if dst, ok := p.resolveAbs(pid, args[1]); ok {
				out = append(out, Event{Path: dst, Op: OpLinkDst, PID: pid, Raw: line})
			}
		}
	case "symlink":
		if len(args) >= 2 {
			if dst, ok := p.resolveAbs(pid, args[1]); ok {
				out = append(out, Event{Path: dst, Op: OpLinkDst, PID: pid, Raw: line})
			}
		}
	case "mkdirat":
		if len(args) >= 2 {
			if path, ok := p.resolveAt(pid, args[0], args[1]); ok {
				out = append(out, Event{Path: path, Op: OpMkdir, PID: pid, Raw: line})
			}
		}
	case "mkdir":
		if len(args) >= 1 {
			if path, ok := p.resolveAbs(pid, args[0]); ok {
				out = append(out, Event{Path: path, Op: OpMkdir, PID: pid, Raw: line})
			}
		}
	case "unlinkat":
		if len(args) >= 2 {
			if path, ok := p.resolveAt(pid, args[0], args[1]); ok {
				out = append(out, Event{Path: path, Op: OpUnlink, PID: pid, Raw: line})
			}
		}
	case "unlink", "rmdir":
		if len(args) >= 1 {
			if path, ok := p.resolveAbs(pid, args[0]); ok {
				out = append(out, Event{Path: path, Op: OpUnlink, PID: pid, Raw: line})
			}
		}
	case "chmod":
		if len(args) >= 1 {
			if path, ok := p.resolveAbs(pid, args[0]); ok {
				out = append(out, Event{Path: path, Op: OpChmod, PID: pid, Raw: line})
			}
		}
	case "fchmodat":
		if len(args) >= 2 {
			if path, ok := p.resolveAt(pid, args[0], args[1]); ok {
				out = append(out, Event{Path: path, Op: OpChmod, PID: pid, Raw: line})
			}
		}
	case "truncate":
		if len(args) >= 1 {
			if path, ok := p.resolveAbs(pid, args[0]); ok {
				out = append(out, Event{Path: path, Op: OpTrunc, PID: pid, Raw: line})
			}
		}
	}

	return out
}
