# ferret (codename)

A wrapper around `curl | bash`-style installers. Runs the install script
under a syscall tracer, records every file it creates or modifies, and
gives you a clean `uninstall` later.

Status: early, x86_64 Linux, works on the installers I've tried. See
"Known limitations" below before trusting it on anything important.

## Install

Requires Go 1.21+. On Debian/Ubuntu/Kali you'll also want `strace`
installed if you intend to use the fallback tracer path (not needed
for the default ptrace tracer).

```bash
git clone https://github.com/l1c7/codename-ferret.git
cd codename-ferret
go build -o ferret ./cmd/ferret
# optional: put it on PATH
sudo install -m 0755 ferret /usr/local/bin/ferret
```

## Usage

Instead of `curl -fsSL https://bun.sh/install | bash`:

```bash
ferret install bun https://bun.sh/install
```

Or from a local script you already downloaded:

```bash
ferret install bun --from ./install.sh
```

Other subcommands:

```bash
ferret list                      # installed packages
ferret files bun                 # paths owned by a package
ferret which ~/.bun/bin/bun      # which package owns this path?
ferret verify bun                # hash-check against the manifest
ferret uninstall bun             # delete CREATED files, leave MODIFIED alone
ferret uninstall bun --dry-run   # preview, touch nothing
ferret uninstall bun --restore-modified   # also revert .bashrc-style changes
ferret install bun --force ...   # reinstall over an existing package
ferret install bun --timeout 10m # give up if the install hangs
ferret gc                        # sweep orphaned package dirs (SIGKILLed installs)
```

The install flow prints the script's SHA-256 and prompts before running.
Use `--yes` to skip the prompt, `--review` to page through the script
first.

## VirusTotal

Set `FERRET_VT_API_KEY` to a VirusTotal API key (the free tier is
enough) and ferret will look the script up before running it. If VT
flags it, you get the stats and a confirmation prompt. Without a key,
ferret just prints the VT GUI URL for the script's hash so you can
check manually in a browser.

```bash
export FERRET_VT_API_KEY=...
ferret install sketchy https://example.com/install.sh
```

## Where things live

```
$XDG_DATA_HOME/ferret/   (or ~/.local/share/ferret/, or $FERRET_HOME)
├── index.json           top-level list of installed packages
└── packages/<name>/
    ├── manifest.json    every tracked file + its op and hashes
    ├── install.sh       the script that ran
    ├── install.log      strace output (empty under the ptrace tracer)
    └── backups/         pre-install copies of MODIFIED files
```

## How it works

Two tracers, picked at runtime:

- **ptrace** (default). ferret forks the install under `PTRACE_O_TRACESYSGOOD`,
  stops at every file-affecting syscall *entry*, reads the path arguments
  from the child's memory, snapshots the pre-image to the backup dir,
  then resumes. Because the snapshot happens before the kernel runs the
  syscall body, there is no race.
- **strace fallback**. Set `FERRET_USE_STRACE=1` to drop back to a
  strace-based pipeline. Useful for bisection if the ptrace tracer
  misbehaves.

Before the install starts, a **prescan** pass hashes and copies a short
list of common dotfiles (`~/.bashrc`, `~/.zshrc`, `~/.gitconfig`, fish /
nushell configs, etc.), giving the tracker a trusted pre-image for the
files installers most often modify.

## Scripts that need root

If an install script calls `sudo`, `doas`, or `pkexec` internally, the
sudo'd children escape a user-mode tracer and half the install would
go unrecorded. ferret detects this and refuses to run as a regular
user, telling you to re-run as root:

```bash
sudo ferret install foo https://example.com/install.sh
```

When ferret is itself root, the script's internal `sudo` calls become
no-ops (sudo as root runs the command directly). ferret follows all
children and preserves your original `$HOME` so the install lands in
your home directory, not `/root`. The manifest is written to root's
ferret store, so later uninstalls need to be run as root too:

```bash
sudo ferret uninstall foo
```

## Known limitations

- **x86_64 Linux only.** ARM64 is one syscall-number table and a
  register shim away.
- **Side effects outside the filesystem aren't tracked.** Spawned
  daemons, enabled systemd units, cron jobs — ferret only reverses
  writes. Check `ferret uninstall --dry-run` to see what it will touch.
- **Shared files between packages** are refcounted — uninstalling one
  package won't delete a file another installed package also claims.
- **Ownership changes aren't tracked.** `chmod` is recorded and
  reversed by `--restore-modified`; `chown`/`chgrp` and xattrs are not
  — uninstall won't restore the original owner.
- **`mmap`-based writes are visible via the preceding `openat`**, so
  classification is correct (we know the file was modified) but the
  moment-of-change may be slightly after the open. The pre-image
  snapshot still runs at `openat` entry, so backup content is right.
- **External SIGKILL** on ferret (OOM, `kill -9`) can leave a package
  dir behind without an index entry. Run `ferret gc` to sweep them.

## Branches

- `main` — current, uses the ptrace syscall-entry tracer.
- `v1` — frozen v1 (strace-based tracer plus the v1.1 polish patches:
  prescan, `which`, refcount, VT URL hint).

## License

TBD — if you want to redistribute, open an issue first.
