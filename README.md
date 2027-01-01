# fure

> Short for *furet*. Watches, follows, and unwinds what `curl | bash`
> just did to your system.

A wrapper around `curl | bash`-style installers. Runs the install script
under a syscall tracer, records the files it creates or modifies while
the script and its synchronous children run, and gives you a clean
`uninstall` later. When tracking has to stop early (io_uring, or a
daemon still running at script exit), fure says so and marks the
manifest as a lower bound.

Status: early, x86_64 Linux, works on the installers I've tried. See
"Known limitations" below before trusting it on anything important.

## Install

Requires Go 1.21+. On Debian/Ubuntu/Kali you'll also want `strace`
installed if you intend to use the fallback tracer path (not needed
for the default ptrace tracer).

The quick way:

```bash
go install github.com/l1c7/fure/cmd/fure@latest
```

Or from source:

```bash
git clone https://github.com/l1c7/fure.git
cd fure
go build -o fure ./cmd/fure
# optional: put it on PATH
sudo install -m 0755 fure /usr/local/bin/fure
```

## Usage

Instead of `curl -fsSL https://bun.sh/install | bash`:

```bash
fure install bun https://bun.sh/install
```

Or from a local script you already downloaded:

```bash
fure install bun --from ./install.sh
```

Other subcommands:

```bash
fure list                      # installed packages
fure show bun                  # detailed info for one package
fure files bun                 # paths owned by a package
fure which ~/.bun/bin/bun      # which package owns this path?
fure verify bun                # hash-check against the manifest
fure diff bun                  # show drift and missing files
fure history                   # chronological log of installs/uninstalls
fure history bun               # ...filtered to one package
fure upgrade bun               # re-fetch the source URL, reinstall if changed
fure uninstall bun             # delete CREATED files, leave MODIFIED alone
fure uninstall bun --dry-run   # preview, touch nothing
fure uninstall bun --restore-modified   # also revert .bashrc-style changes
fure uninstall bun --no-service-cleanup # skip systemctl/udev/cron reloads
fure drift bun                 # files changed/added since install (self-updates, first-run)
fure drift --all               # drift for every installed package
fure dryrun foo https://.../install.sh  # run inside a bwrap sandbox; nothing persists
fure install bun --force ...   # reinstall over an existing package
fure install bun --timeout 10m # give up if the install hangs
fure clean --older-than 720h   # report pre-image backups older than 30d
fure clean --older-than 720h --yes   # ...and actually prune them
fure gc                        # sweep orphaned package dirs (SIGKILLed installs)
```

The install flow prints the script's SHA-256 and prompts before running.
Use `--yes` to skip the prompt, `--review` to page through the script
first.

## Trust, reproducibility, and scripting

- **TOCTOU pin.** `fure install <name> <url> --expected-sha256 <hash>` refuses
  the install when the fetched body doesn't match the hash. Use this if you
  reviewed the URL's content elsewhere — say in a browser or on a mirror —
  and want fure to prove the bytes haven't changed between then and now.
- **Detached GPG signatures.** `--sig <url>` or `--sig-file <path>` points
  at a detached signature. fure fetches the signature (atomic, same safeties
  as the script itself), then runs `gpg --verify` before anything executes.
  `--keyring <file>` scopes verification to a project-local keyring so an
  unrelated trusted key on your ring can't accidentally validate.
- **Atomic fetch.** fure writes to `install.sh.partial` and only renames on
  full success. A dropped connection leaves the `.partial` behind for
  inspection but never leaves a live `install.sh` that bash could execute
  mid-line. Content-Length is enforced when the server declares it.
- **Lockfiles.** `fure lock <name>` writes a `fure.lock` pinning the current
  install's script hash. `fure install --lock fure.lock` refuses to proceed
  if the fetched content hashes to anything else. Commit the lockfile for
  reproducible `fure install` across machines and weeks.
- **JSON output.** Every read-only command plus `install` and `uninstall`
  takes `--json` for stable machine-readable output. Pipe into `jq`:
  ```bash
  fure list --json | jq '.[] | select(.install_failed)'
  fure verify bun --json | jq '.ok'
  fure drift --all --json | jq '.[].new[]'
  ```

## Discovering installs that pre-date fure

fure only tracks what it was present for. For curl|bash tools you
already installed before trying fure, there's `fure discover`:

```
$ fure discover
NAME    STATUS     FILES  SIZE     AGE    ROOTS            DOTFILES
bun     adoptable  2641   143 MiB  12d    ~/.bun           .bashrc,.zshrc
nvm     adoptable  3428   312 MiB  47d    ~/.nvm           .bashrc
rustup  adoptable  1823   504 MiB  122d   ~/.cargo,~/.rustup  .bashrc,.zshrc
ollama  adoptable  77     2.5 GiB  21d    /usr/local/lib/ollama,/usr/share/ollama
```

It matches a hand-curated registry (bun, uv, deno, rustup, nvm,
ollama, starship, pyenv, volta, sdkman, oh-my-zsh, pnpm, mise) and
reports what's present + which shell rc files carry its PATH stanza.

Then `fure adopt <name>` writes a synthetic manifest so the normal
fure commands work on it:

```
$ fure adopt bun
fure: adopting "bun" (2641 files, 143 MiB, 2 dotfile(s) with markers)
  ~/.bashrc: +3 line(s) will be reverted on uninstall
  ~/.zshrc: +5 line(s) will be reverted on uninstall
proceed? [y/N] y
fure: adopted "bun" — 2648 entries recorded

$ fure uninstall bun --restore-modified
fure: uninstalled "bun" — … 3 restored, 0 errors
```

Caveat: adopt is retroactive, so there's no pre-image to restore to.
The registry carries the install's known marker substrings (e.g.
`BUN_INSTALL`, `NVM_DIR`, `cargo/env`); `discover` grabs the
surrounding non-blank block around each marker hit, and `uninstall
--restore-modified` strips exactly those blocks from the dotfile.
Your edits above or below the installer's stanza survive. If the
installer appended lines that don't bear a known marker, those stay.

## Beyond-filesystem observability

fure records more than just files. These signals are captured during
install and surfaced on `fure show <name>` + again at uninstall time:

- **Side-effect invocations with argv.** Every call to a state-changing
  binary (`iptables`, `systemctl`, `modprobe`, `useradd`, `nft`, …) is
  recorded *with its full argv*. "iptables×1" tells you nothing;
  "iptables -A INPUT -p tcp --dport 6379 -j ACCEPT" tells you exactly
  what to undo.
- **Outbound connects.** Every `connect(2)` the install made —
  destination IP and port, flagged as `DNS` when it's port 53 or 853.
  Dedup'd. Useful when you want to know what the installer actually
  phoned home to.
- **New kernel modules.** Pre/post diff of `/proc/modules`.
- **New users and groups.** Pre/post diff of `/etc/passwd` and
  `/etc/group`. The modified file is already tracked, but having the
  names called out explicitly beats grepping the diff.
- **New listening sockets.** Pre/post diff of `/proc/net/{tcp,udp,unix}`
  catches daemons the install spawned that opened a port — even when
  the daemon used io_uring and the tracer missed it.
- **Left-running processes.** When the install script exits while
  traced children are still alive (daemons, `nohup` jobs, double-forks),
  fure records each pid, kernel start time, comm, and cmdline, detaches
  cleanly so the install returns promptly, and marks the manifest
  `tracking_incomplete`. `fure show` and `fure uninstall` re-check
  liveness using the start time so a reused PID is never labelled as
  the old process. These processes keep running after `fure uninstall`;
  fure tells you which ones are still alive so you can stop them if you
  mean to.
- **File capabilities.** Every CREATED executable scanned for
  `security.capability` xattr. `setcap` grants privilege beyond
  setuid and routinely escapes notice.

Example (from a sample install):

```
fure: install also invoked: systemctl×1, iptables×1 — uninstall won't reverse these
fure: install dialed 2 unique destination(s); see 'fure show e' for the list

$ fure show e | tail -8
...
side-effect invocations recorded:
  systemctl --version
  iptables --version

outbound connects:
  inet6://fe80:0:0:0:0:0:0:1:53  (DNS)
  unix:/var/run/nscd/socket
```

## Sandboxed installs: `fure sandbox`

A persistent isolation layer for scripts you want to **run** without
them touching the host. Think Flatpak for `curl | bash`:

```bash
# Installers that need to reach the network for their payloads
# (nearly every real one) must opt in with --net=share:
fure sandbox install bun https://bun.sh/install \
    --entry /root/.bun/bin/bun --net=share

fure sandbox run bun --version                 # runs inside the sandbox
fure sandbox run bun install react             # state persists across runs
fure sandbox list
fure sandbox uninstall bun                     # drop everything in one rm
```

What the sandbox gives the install:

- **Isolated $HOME** at `/root` inside, backed by
  `$FURE_HOME/sandboxes/<name>/home` — survives across runs.
- **Fixed prefix** at `/opt/<name>` (exported as `$FURE_PREFIX`) —
  stable mount point for installers that honor a prefix env var.
- **Read-only host** for /usr, /etc, /bin, /lib* — scripts can
  execute system tools but can't modify them.
- **Network**: opt-in only. The default `--net=none` isolates the
  sandbox from any network, which is the right default for a
  self-contained artifact but means a real installer download step
  will fail DNS. Pass `--net=share` to join the host network
  namespace for the install (and later `fure sandbox run`), or
  pre-fetch the script with `--from FILE`.
- **Isolated /tmp, /run, /var** (tmpfs, discarded on sandbox exit).

Honest limit: installers that insist on writing to `/usr/local` or
`/etc` without a prefix/HOME env-var opt-out will fail with EPERM.
The host's system dirs are mounted read-only, and unprivileged user
namespaces can't DAC-override files whose owner uid isn't mapped.
The common curl|bash tools (`bun`, `rustup`, `uv`, `deno`, `nvm`,
`mise`, `pipx`, `pnpm`) all respect prefix env vars and work fine.

Requires `bubblewrap` (`apt install bubblewrap`).

## Observability into what fure can't reverse

An honest tracer should tell you about the things it **can't** fix as
clearly as the things it can. fure surfaces three categories at install
and again at uninstall:

- **Non-fs side effects.** When an install invokes `modprobe`,
  `iptables`, `nft`, `ufw`, `firewall-cmd`, `useradd`/`groupadd` and
  friends, `systemctl`, `sysctl`, `gsettings`, `dconf`, `semanage`, or
  `update-alternatives`, fure records the call in the manifest. Install
  prints a summary; uninstall reprints it so you know what was NOT
  reversed (`uninstall won't undo an iptables rule`). The underlying
  files are still tracked and removed; the runtime state changes are
  on you.
- **io_uring.** If the install opens a ring (`io_uring_setup`), file
  operations through that ring bypass ptrace entirely — the manifest
  will be incomplete. fure WARNs at install and prints a reminder at
  uninstall so you treat the file list as a lower bound, not a complete
  record.
- **Daemons left at script exit.** If a traced child is still alive
  when the install script exits, fure records it, detaches, and marks
  the manifest `tracking_incomplete`. It warns at install, `show`, and
  uninstall; treat the file list as a lower bound from that point on.
- **Tracer-detection probes.** An install that reads `/proc/self/status`
  or `/proc/<pid>/status` is checking whether it's being watched.
  That's not necessarily malicious (some binaries just do it) but it's
  noteworthy. fure records every probed path and WARNs at install time.

## What fure handles beyond raw file deletion

- **Nested package managers.** Files that `apt`/`dnf`/`pacman` already
  own are flagged in the manifest and left alone on uninstall — removing
  them would strand whatever else depends on the native package. The
  uninstall output tells you the exact `apt remove` / `dnf remove` /
  `pacman -R` command to run if you also want the system package gone.
- **systemd / udev / cron.** Before deleting a tracked `.service`,
  `.timer`, `.rules` or `/etc/cron.d/*`, fure runs `systemctl stop +
  disable`, reloads `udevadm`, and reloads cron — so you don't end up
  with orphan running processes or dangling `.wants/` symlinks. Pass
  `--no-service-cleanup` to bypass.
- **Line-level dotfile revert.** For text files appended during install
  (classic `~/.bashrc` additions), fure records the exact added lines.
  `uninstall --restore-modified` removes those specific lines wherever
  they appear in the file — user edits added above or below survive.
  Falls back to whole-file restore when the appended block isn't found
  verbatim (user reformatted it).
- **Full metadata revert.** For every Modified file fure captures
  mode, uid, gid, and extended attributes (xattrs) at install time, and
  metadata-only changes through `chmod`, `chown`/`chgrp`, and
  `setxattr`/`removexattr` produce a Modified entry even when the file's
  contents don't change. `uninstall --restore-modified` reverses all of
  them. Restoring another user's ownership requires root; a non-root
  owner can still restore their own group. `chattr` flags are ioctl-based
  and not tracked (see Known limitations).
- **Reflink pre-image backups.** On copy-on-write filesystems (btrfs,
  xfs with `reflink=1`, bcachefs) fure uses `FICLONE` to snapshot the
  pre-image at zero data cost. Falls back to a byte copy on non-CoW
  storage. Default size cap is now 1 GiB (was 100 MiB); override with
  `FURE_MAX_BACKUP_MB`.
- **Drift detection.** `fure drift <name>` surfaces files that changed
  or were added under an install's dirs after the fact: self-updating
  tools like `rustup`/`uv`/`deno` that rewrite themselves later, or
  first-run config dirs the binary creates on its own. It also
  auto-probes `~/.cache/<name>`, `~/.config/<name>`,
  `~/.local/share/<name>`, and `~/.local/state/<name>` by default, so
  runtime artifacts a tool creates outside its install dir still show
  up. Pass `--no-auto-roots` to disable.
- **Sandboxed dry-run.** `fure dryrun <name> <url>` runs the install
  inside a bubblewrap sandbox with tmpfs over every writable system
  root. The script executes end-to-end, fure reports what it *would*
  have touched, and the real filesystem stays untouched. Requires
  `bubblewrap` installed.

## VirusTotal

Set `FURE_VT_API_KEY` to a VirusTotal API key (the free tier is
enough) and fure will look the script up before running it. If VT
flags it, you get the stats and a confirmation prompt. Without a key,
fure just prints the VT GUI URL for the script's hash so you can
check manually in a browser.

```bash
export FURE_VT_API_KEY=...
fure install sketchy https://example.com/install.sh
```

## Where things live

```
$XDG_DATA_HOME/fure/   (or ~/.local/share/fure/, or $FURE_HOME)
├── index.json           top-level list of installed packages
├── index.json.lock      flock file (serializes concurrent installs)
├── history.jsonl        append-only log of installs/uninstalls/upgrades
└── packages/<name>/
    ├── manifest.json    every tracked file + its op and hashes
    ├── install.sh       the script that ran
    ├── install.log      strace output (empty under the ptrace tracer)
    └── backups/         pre-install copies of MODIFIED files
```

When fure runs as root, its store is always the root account's
`~/.local/share/fure` (typically `/root/.local/share/fure`), ignoring
`$HOME`, `$XDG_DATA_HOME`, and `$SUDO_USER`. It is created mode `0700`
and fure refuses to use a root store whose directory or ancestors are
owned by another user or group/world-writable. `$FURE_HOME` still
overrides the location if it passes the same checks. The install
script itself still runs with the invoking user's `$HOME` (when via
`sudo`).

## Environment

```
FURE_HOME              override data dir (default: $XDG_DATA_HOME/fure)
FURE_VT_API_KEY        VirusTotal API key for script lookup
FURE_VT_UPLOAD=1       enable --vt-upload by default (sends unknown scripts to VT)
FURE_USE_STRACE=1      use the strace fallback tracer instead of ptrace
FURE_ALLOW_PREFIXES    colon-separated prefixes to allow despite blacklist
FURE_MAX_BACKUP_MB     cap for pre-image backup size (default 1024; 0 = unlimited)
```

## How it works

Two tracers, picked at runtime:

- **ptrace** (default). fure forks the install under `PTRACE_O_TRACESYSGOOD`,
  stops at every file-affecting syscall *entry*, reads the path arguments
  from the child's memory, snapshots the pre-image to the backup dir,
  then resumes. Because the snapshot happens before the kernel runs the
  syscall body, there is no race.
- **strace fallback**. Set `FURE_USE_STRACE=1` to drop back to a
  strace-based pipeline. Useful for bisection if the ptrace tracer
  misbehaves. It sees syscalls only after they return, so it relies on
  file birth time (`statx`) to tell freshly created files from
  pre-existing ones; see Known limitations.

Before the install starts, a **prescan** pass hashes and copies a short
list of common dotfiles (`~/.bashrc`, `~/.zshrc`, `~/.gitconfig`, fish /
nushell configs, etc.), giving the tracker a trusted pre-image for the
files installers most often modify. Pre-image copies (including prescan
and symlink targets) honor `FURE_MAX_BACKUP_MB`; oversized files are
still hashed but not copied, and uninstall refuses to claim a content
restore for them.

## Scripts that need root

If an install script calls `sudo`, `doas`, or `pkexec` internally, the
sudo'd children escape a user-mode tracer and half the install would
go unrecorded. fure detects this and refuses to run as a regular
user, telling you to re-run as root:

```bash
sudo fure install foo https://example.com/install.sh
```

When fure is itself root, the script's internal `sudo` calls become
no-ops (sudo as root runs the command directly). fure follows all
children and preserves your original `$HOME` so the install lands in
your home directory, not `/root`. The manifest is written to root's
fure store, so later uninstalls need to be run as root too:

```bash
sudo fure uninstall foo
```

## Known limitations

- **x86_64 Linux only.** ARM64 is one syscall-number table and a
  register shim away.
- **Side effects aren't *reversed*, only recorded.** Spawned daemons,
  loaded kernel modules, enabled systemd units, `useradd`/`iptables`/
  `modprobe` invocations, new listeners, outbound connects, and file
  capabilities are all captured on the manifest and re-printed at
  uninstall as a "here's what won't be auto-undone" list. `fure
  uninstall` reverses filesystem changes; undoing network/service
  state is on you.
- **Shared files between packages** are refcounted — uninstalling one
  package won't delete a file another installed package also claims.
- **`mmap`-based writes are visible via the preceding `openat`**, so
  classification is correct (we know the file was modified) but the
  moment-of-change may be slightly after the open. The pre-image
  snapshot still runs at `openat` entry, so backup content is right.
- **External SIGKILL** on fure (OOM, `kill -9`) can leave a package
  dir behind without an index entry. Run `fure gc` to sweep them.
- **Daemons and background children end tracking at script exit.**
  fure keeps tracing every child while the install script is alive,
  including children that call `setsid`, double-fork, or use `nohup`.
  Synchronous children (`setsid --wait`, `wait`, ordinary foreground
  commands) therefore stay fully tracked. If the script exits while a
  traced child is still running, fure records the process and detaches
  it so the install returns promptly, sets `tracking_incomplete`, and
  warns at install, `fure show`, and uninstall. Files that child
  changes after script exit are not tracked and cannot be removed or
  restored by `fure uninstall`. `fure uninstall` does NOT kill these
  processes; use the start-time-aware liveness shown by `fure show`.
  A process the tracer never saw (for example one launched later by a
  service manager) may still appear via the post-install `/proc` diff
  if its cmdline references an owned path. The `FURE_USE_STRACE=1`
  fallback does not have this script-exit handling and still waits for
  traced descendants.
- **Strace fallback is best-effort.** `FURE_USE_STRACE=1` snapshots
  after each syscall returns, so the pre-image for a truncate or
  overwrite can race with the install's write. New-file classification
  relies on `statx` birth time: on a filesystem or kernel without btime
  support, a newly created file may be classified as MODIFIED rather
  than CREATED (conservative — an existing file is not deleted, but the
  new file may be left behind). Prescan dotfiles still get race-free
  pre-images. Use the default ptrace tracer for accurate tracking.
- **io_uring is invisible to ptrace.** Modern git (used by some
  installers' clone steps) uses io_uring; fure warns at install
  time, and in that case the file list is a lower bound.
- **ioctl-based metadata changes are not traced.** `chattr`/immutable
  flags (and other filesystem-specific ioctls) don't go through the
  file syscalls fure intercepts, so they produce no Modified entry and
  are not reverted. `chmod`, `chown`/`chgrp`, and xattr/ACL changes are
  traced.

## Branches

- `main` — current, uses the ptrace syscall-entry tracer.
- `v1` — frozen v1 (strace-based tracer plus the v1.1 polish patches:
  prescan, `which`, refcount, VT URL hint).

## License

MIT. See `LICENSE`.
