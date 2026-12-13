# reverse-bin-detector

Turns an app directory into the `App` that [reverse-bin](https://github.com/tarasglek/caddy-reverse-bin) runs: command, sandbox, environment, address and readiness. Packaged by [reverse-bin-hosting](https://github.com/tarasglek/reverse-bin-hosting), whose Caddyfile calls it per request host.

```sh
reverse-bin-detector [--public-host=HOST] APP_DIR                          # print the App as JSON
reverse-bin-detector [--public-host=HOST] --as-app[-dev] APP_DIR -- CMD...  # run CMD in the app's sandbox
```

## App kinds

| Kind | Detected by | Runs |
|---|---|---|
| explicit | `REVERSE_BIN_COMMAND` | `sh -c "$REVERSE_BIN_COMMAND"` |
| deno | `main.ts` | `deno serve --watch --allow-all --host $REVERSE_BIN_HOST --port $REVERSE_BIN_PORT main.ts` |
| static | `index.html` or `dist/index.html` | `reverse-bin-caddy run`, a file server on `/run/reverse-bin/static-apps/app-<hash>/reverse-bin.sock`; dot paths (`.env`, `.git/`) answer 404, except `/.well-known/` |
| binary | otherwise, an executable at the top of the app dir; of several, the one whose name (before its first dot, or whole) is closest to the dir name by edit distance; a tie is an error | `./<executable>`, listening on `$REVERSE_BIN_HOST:$REVERSE_BIN_PORT` |

Apps without listener overrides get `REVERSE_BIN_HOST=127.0.0.1` and `REVERSE_BIN_PORT=8000`. They listen on TCP as usual inside `/usr/lib/reverse-bin/resocket-uproot`, which maps fixed ports to `/run/reverse-bin/apps/app-<hash>/<port>.sock`. This preserves HTTP request URLs in Deno, unlike listening on a Unix socket directly. Caddy needs a reverse-bin plugin with socket-directory upstream support.

Setting `REVERSE_BIN_HOST`, `REVERSE_BIN_PORT`, or additional `REVERSE_BIN_BIND_TCP` ports keeps normal TCP (a free loopback port unless configured). For builds without the fork or a compatible plugin, use `go build -ldflags '-X main.uprootPath=' .` to keep TCP. With `SOCKET_PATH` (relative, inside the app dir), an app listens on that Unix socket directly instead; the detector creates its directory and the launched command removes a stale socket first. Deno does not support `SOCKET_PATH`.

## App configuration

The app's `.env`, or `secrets.enc.json` decrypted by sops (age key from `SOPS_AGE_KEY_FILE`), not both. Every key reaches the app, plus the listener variables above, `REVERSE_BIN_PUBLIC_HOST`, and `HOME=<app>/data`, `TMPDIR=data`, `PATH` unless set.

| Key | Meaning | Default |
|---|---|---|
| `REVERSE_BIN_COMMAND` | Shell command instead of the detected kind | — |
| `REVERSE_BIN_HOST`, `REVERSE_BIN_PORT` | Use normal TCP with this listen address | `127.0.0.1`, `8000` with mapping or a free TCP port without it |
| `SOCKET_PATH` | Unix socket to listen on directly instead | unset |
| `REVERSE_BIN_HEALTH_PATH` | Opt-in HTTP readiness request path; empty: ready once it accepts a connection | empty |
| `REVERSE_BIN_HEALTH_METHOD` | Method for the opt-in request | `HEAD` |
| `REVERSE_BIN_HEALTH_STATUS` | Status the opt-in request must answer, `200` or `2xx` | any response |
| `REVERSE_BIN_PUBLIC_HOST` | Public host the app is served at over https; overrides `--public-host` | from Caddy |
| `REVERSE_BIN_BIND_TCP` | Fixed TCP ports or ranges the app may also bind, e.g. `9229,32000-32768` (`0` is accepted and changes nothing) | — |

Any other `REVERSE_BIN_*` key is an error.

## Sandbox

`unshare --pid --kill-child` (descendants die with the app) around [landrun](https://github.com/zouuup/landrun), with `sh` as the namespace's PID 1 so the app itself gets SIGTERM (PID 1 ignores signals it has no handler for): the app dir read-only and executable, `data/` writable, network allowed except for static apps. An app binds its own TCP port, any port the kernel picks (`bind` to port 0), and `REVERSE_BIN_BIND_TCP`, so its code cannot choose another app's port or Caddy's. Landlock does not govern autobind: `listen()` without `bind()` always gets a kernel-picked port, on every interface; the rule stops an app choosing a port, nothing more. The rule confines the running app, not its owner: `.env` chooses the ports, and `--as-app` commands bind freely. It connects only to unix sockets in its app dir and the resolver's. Requires kernel Landlock ABI ≥ 11 (Linux 7.3+); the detector refuses to plan without it. landrun runs strict. `unshare` and `landrun` are absolute and start with the app's env, so the variables glibc distrusts in setuid programs (`LD_*`, `GLIBC_TUNABLES`, `GCONV_PATH`, `LOCPATH`, `NLSPATH`, `MALLOC_TRACE`, …) are refused there; set them in the launch command. `TMPDIR`, `TZDIR`, the resolver's options and the malloc tunables are allowed: nothing before the sandbox acts on them harmfully. App files are read through `os.Root`, so a symlink out of the app dir is an error; sops runs under landrun with no network. `--as-app-dev` makes the source writable.

Isolation is chosen per host in `/etc/reverse-bin/isolation`, one word; no file means `unshare`, anything else is refused:

| Word | Runs | Needs | Gives up |
|---|---|---|---|
| `unshare` | unshare → landrun → sh → app (above) | unprivileged user namespaces | — |
| `landrun` | landrun → app | Landlock only | own PID/IPC namespaces: apps see each other's processes and share SysV IPC; a child that calls `setsid` escapes the stop |
| `gvx` | landrun → [rungvx](https://github.com/tarasglek/gvx) (gVisor, systrap; our fork of [gvx](https://github.com/gfire-sigs/gvx) passing signals to the guest) → app | Landlock, ptrace (Yama ≤ 1) | ~0.1 s start and ~15–70 MB more per running app (cgroup memory, b550); the guest sees only `/usr`, `/lib*`, `/etc/alternatives` and the app dir (`/bin/sh` only in `/bin`; nothing from `/home`); static apps and `--as-app`/rb-ssh run as under `landrun` |

Under `gvx` the guest has its own kernel, PID tree and network stack; Caddy dials a socket rungvx publishes in a private dir under `/run/reverse-bin/static-apps`. A `SOCKET_PATH` app listens on `/run/reverse-bin/app.sock` in the guest instead (gVisor cannot create sockets in host dirs); another `.env` key repeating the path is refused, so pass `"$SOCKET_PATH"` in the command. A command run as `sh -c 'CMD'` without `exec` loses the stop: SIGTERM ends `sh` (PID 1) and the guest with it. The guest cannot create unix sockets or fifos in `data/` (use `/tmp`), its `127.0.0.1` is its own (the host is `10.0.2.2`), and its `/etc` is gvx's (passwd, hosts, resolver, CA bundle) plus the host's `localtime`, `timezone` (zone name, for tzlocal) and `mime.types`. rungvx accepts on the published socket before the app listens, so readiness is `GET /` unless `REVERSE_BIN_HEALTH_PATH` is set; an empty one counts as ready at once. rungvx leads the app's process group: reverse-bin's SIGTERM goes to guest PID 1 (the app, after `exec`), and rungvx exits with its status; a second signal or SIGKILL ends the guest at once.

Under `landrun`, reverse-bin stops the app through its process group (caddy-reverse-bin starts it with `Setpgid` and signals `-pgid`). An `--as-app`/rb-ssh command without a terminal runs in a group of its own, which the detector kills when the command exits or the detector's parent does; if the detector itself is SIGKILLed, the group lives on. With a terminal nothing is supervised: a hangup is a SIGHUP to the foreground group only, so `nohup`, `disown` or an ignored SIGHUP outlive the session.

## Per-app SSH: `rb-ssh`

Invoked as `rb-ssh`, the detector maps an SSH key to an app and runs the session in its `--as-app-dev` sandbox. Each `authorized_keys` line names its app:

```
restrict,pty,command="/usr/lib/reverse-bin/rb-ssh todo" ssh-ed25519 AAAA... todo
```

It accepts only `rb-ssh APP` or `rb-ssh -c "<dir>/rb-ssh APP"` (it is also the service user's login shell). No `SSH_ORIGINAL_COMMAND` starts `bash -i`; otherwise `sh -c "$SSH_ORIGINAL_COMMAND"`, which is how `git push reverse-bin@host:.` reaches the checkout. sftp and scp are refused. `PATH`, the apps root and the age key path are compiled in.

## Development

```sh
make check   # vet, gofmt, tests; Landlock tests fail below ABI 11 or without landrun
make ci      # the same, tests in unkernel (Linux 7.3 as wasm; Node >= 24.20)
```

To release `vX.Y.Z`: write `release-notes/vX.Y.Z.md` (at most 100 words), run `make release-notes TAG=vX.Y.Z` and `make deps-check` (commit any diff), then push the tag.
