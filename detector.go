package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// App is reverse-bin's App: exactly what the plugin runs.
type App struct {
	Executable       []string `json:"executable"`
	WorkingDirectory string   `json:"working_directory"`
	Envs             []string `json:"envs"` // sorted KEY=value
	ReverseProxyTo   string   `json:"reverse_proxy_to"`
	HealthMethod     string   `json:"health_method,omitempty"`
	HealthPath       string   `json:"health_path,omitempty"`
	HealthStatus     int      `json:"health_status,omitempty"`
	isolation        string   // the host's mode, if sandboxed
}

// Keys an app sets in .env or secrets.enc.json. Any other REVERSE_BIN_* key
// is an error, so a misspelt one fails loudly.
const (
	KeyReverseBinCommand      = "REVERSE_BIN_COMMAND"
	KeyReverseBinHost         = "REVERSE_BIN_HOST"
	KeyReverseBinPort         = "REVERSE_BIN_PORT"
	KeySocketPath             = "SOCKET_PATH"
	KeyReverseBinHealthMethod = "REVERSE_BIN_HEALTH_METHOD"
	KeyReverseBinHealthPath   = "REVERSE_BIN_HEALTH_PATH"
	KeyReverseBinHealthStatus = "REVERSE_BIN_HEALTH_STATUS"
	KeyReverseBinPublicHost   = "REVERSE_BIN_PUBLIC_HOST"
	KeyReverseBinBindTCP      = "REVERSE_BIN_BIND_TCP"
)

var knownKeys = []string{KeyReverseBinCommand, KeyReverseBinHost, KeyReverseBinPort, KeyReverseBinHealthMethod,
	KeyReverseBinHealthPath, KeyReverseBinHealthStatus, KeyReverseBinPublicHost, KeyReverseBinBindTCP}

type kind string

const (
	explicitApp kind = "explicit"
	denoApp     kind = "deno"
	staticApp   kind = "static"
	binaryApp   kind = "binary"
)

// preSandboxEnv is glibc's UNSECURE_ENVVARS (sysdeps/generic/unsecvars.h,
// glibc 2.41), the variables it drops for setuid programs, without LD_*
// (refused by prefix) and without those an app sets for itself that nothing
// before the sandbox acts on harmfully: TMPDIR (the detector's own default),
// TZDIR, the resolver's HOSTALIASES, LOCALDOMAIN, RES_OPTIONS and
// RESOLV_HOST_CONF, and the malloc tunables, which only size unshare's
// allocator. Before the sandbox only unshare runs glibc with the app's env
// (landrun is static Go); it calls setlocale, gettext and getpwuid (so NSS
// loads, hence NIS_PATH), but no resolver, time-zone or temporary-file
// function. Under gvx rungvx, static Go at an absolute path, also runs
// with it.
var preSandboxEnv = []string{
	"GCONV_PATH", "GETCONF_DIR", "GLIBC_TUNABLES", "LOCPATH", "MALLOC_TRACE", "NIS_PATH", "NLSPATH",
}

// plan builds the App for appDir. A non-nil command replaces the app's own
// (--as-app); writable makes the source writable (--as-app-dev).
func plan(ctx context.Context, appDir, publicHost string, sandboxed bool, command []string, writable bool) (App, error) {
	isolation := ""
	if sandboxed {
		if err := RequireLandlock(); err != nil {
			return App{}, err
		}
		mode, err := readIsolation()
		if err != nil {
			return App{}, err
		}
		isolation = mode
	}
	env, err := loadEnv(ctx, appDir, sandboxed)
	if err != nil {
		return App{}, err
	}
	for k := range env {
		if strings.HasPrefix(k, "REVERSE_BIN_") && !slices.Contains(knownKeys, k) {
			return App{}, fmt.Errorf("unknown key %s; known: %s", k, strings.Join(knownKeys, ", "))
		}
		// unshare and landrun start with the app's env, before the sandbox
		// exists: the dynamic loader and glibc would act on these there.
		if strings.HasPrefix(k, "LD_") || slices.Contains(preSandboxEnv, k) {
			return App{}, fmt.Errorf("%s would act before the sandbox; set it in the launch command instead", k)
		}
		// rungvx reads these (volume dir, debug log, control socket) outside
		// the guest, under gvx isolation.
		if strings.HasPrefix(k, "GVX_") {
			return App{}, fmt.Errorf("%s would configure the gvx sandbox; not supported", k)
		}
	}
	if err := setPublicHost(env, publicHost); err != nil {
		return App{}, err
	}
	k, entry, err := detectKind(appDir, env)
	if err != nil {
		return App{}, err
	}
	a := App{WorkingDirectory: appDir, HealthPath: env[KeyReverseBinHealthPath], HealthMethod: strings.ToUpper(env[KeyReverseBinHealthMethod])}
	if s := env[KeyReverseBinHealthStatus]; s != "" {
		if a.HealthStatus, err = strconv.Atoi(strings.TrimSuffix(s, "xx")); err != nil {
			return App{}, fmt.Errorf("%s: want a code like 200 or a class like 2xx, got %q", KeyReverseBinHealthStatus, s)
		}
	}
	_, hasHost := env[KeyReverseBinHost]
	_, hasPort := env[KeyReverseBinPort]
	rel, unix := env[KeySocketPath]
	if unix && (hasHost || hasPort) {
		return App{}, fmt.Errorf("both TCP listener config and %s are set", KeySocketPath)
	}
	bindTCP, err := parseBindTCP(env[KeyReverseBinBindTCP])
	if err != nil {
		return App{}, err
	}
	asApp := command != nil
	// gvx isolates tenant code that serves; static apps and --as-app
	// sessions get landrun alone.
	gvx := isolation == isolateGvx && k != staticApp && !asApp
	if isolation == isolateGvx && !gvx {
		isolation = isolateLandrun
	}
	var socketDir, publish string
	if gvx || k == staticApp {
		// Caddy dials a socket served here: by Caddy's file server, or
		// rungvx publishing the guest's listener.
		if socketDir, err = appSocketDir(appDir); err != nil {
			return App{}, err
		}
	}
	var fallback []string // the app's own command
	var useUproot bool
	switch {
	case k == staticApp:
		if unix || hasHost || hasPort || len(bindTCP) > 0 {
			return App{}, fmt.Errorf("static file server only supports reverse-bin-managed Unix sockets")
		}
		// The static sandbox has no network grant, so it serves a unix socket
		// in a directory of its own. Caddy's file server removes a stale one.
		a.ReverseProxyTo = "unix/" + filepath.Join(socketDir, "reverse-bin.sock")
		config, err := staticConfig(a.ReverseProxyTo, entry)
		if err != nil {
			return App{}, err
		}
		fallback = []string{"sh", "-c", staticServer, "sh", config}
	case unix:
		if k == denoApp {
			return App{}, fmt.Errorf("main.ts does not support %s", KeySocketPath)
		}
		path, err := appSocket(appDir, rel)
		if err != nil {
			return App{}, err
		}
		a.ReverseProxyTo = "unix/" + path
		if gvx {
			// Another key naming the same path would still point the app
			// at data/, where the guest cannot listen.
			for name, v := range env {
				if name != KeySocketPath && (v == rel || v == path) {
					return App{}, fmt.Errorf("%s repeats %s, which gvx moves; use \"$%s\" in %s", name, KeySocketPath, KeySocketPath, KeyReverseBinCommand)
				}
			}
			env[KeySocketPath], publish = gvxGuestSocket, "unix:"+gvxGuestSocket
		}
		// Removed inside the launched command: after reverse-bin's
		// single-instance claim, so never another copy's live socket.
		fallback = append([]string{"sh", "-c", `rm -f -- "$SOCKET_PATH" && exec "$@"`, "sh"}, kindCommand(k, env, entry)...)
	case uprootPath != "" && !gvx && command == nil && !hasHost && !hasPort && len(bindTCP) == 0:
		// (Under gvx rungvx publishes the guest's port; uproot's sockets
		// could not be created in a host dir from the guest.)
		// The app listens on TCP as usual; uproot turns each listen on port N
		// into socketDir/N.sock and Caddy proxies to the first that accepts.
		// No TCP port to pick, race for, or share with other tenants.
		sum := sha256.Sum256([]byte(filepath.Clean(appDir)))
		socketDir = filepath.Join(socketRoot, "app-"+hex.EncodeToString(sum[:])[:16])
		if err := os.MkdirAll(filepath.Join(socketDir, "tmp"), 0o700); err != nil {
			return App{}, err
		}
		env[KeyReverseBinHost], env[KeyReverseBinPort] = "127.0.0.1", "8000"
		env["UPROOT_TMP_DIR"] = filepath.Join(socketDir, "tmp")
		a.ReverseProxyTo = "unix/" + socketDir + "/"
		fallback = kindCommand(k, env, entry) // wrapped in uproot once env is final
		useUproot = true
	default:
		host := cmp.Or(env[KeyReverseBinHost], "127.0.0.1")
		// Caddy dials this address with the visitor's request: only loopback.
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() && !ip.IsUnspecified() {
			return App{}, fmt.Errorf("%s=%s: want a loopback or wildcard IP", KeyReverseBinHost, host)
		}
		port := env[KeyReverseBinPort]
		if port == "" {
			if port, err = freePort(host); err != nil {
				return App{}, err
			}
		}
		env[KeyReverseBinHost], env[KeyReverseBinPort] = host, port
		dialHost := host
		if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
			dialHost = "127.0.0.1"
		}
		a.ReverseProxyTo = net.JoinHostPort(dialHost, port)
		bindTCP = append([]string{port}, bindTCP...)
		fallback = kindCommand(k, env, entry)
		publish = port
	}
	if gvx {
		a.ReverseProxyTo = "unix/" + filepath.Join(socketDir, "app.sock")
		bindTCP = nil // the guest's ports are its own
		// rungvx accepts on app.sock before the app listens: only an HTTP
		// answer means ready.
		if _, ok := env[KeyReverseBinHealthPath]; !ok {
			a.HealthPath = "/"
		}
	}
	if !asApp {
		command = fallback
	}
	setDefault(env, "PATH", os.Getenv("PATH"))
	setDefault(env, "HOME", filepath.Join(appDir, "data"))
	setDefault(env, "TMPDIR", "data")
	if k == denoApp {
		env["DENO_NO_UPDATE_CHECK"] = "1"
	}
	if useUproot {
		// uproot runs an absolute path, and --keep-env still resets PATH, HOME
		// and TMPDIR (HOME=/root costs Deno 150 ms of cache-write retries):
		// pass the app's. The command is resolved here on the app's PATH, not
		// by a shell inside uproot, which would cost every trapped syscall of
		// a shell start (0.8 ms).
		exe, err := lookPathIn(command[0], env["PATH"], appDir)
		if err != nil {
			return App{}, err
		}
		command = append([]string{uprootPath, "-r", "/", "--keep-env",
			"-e", "PATH=" + env["PATH"], "-e", "HOME=" + env["HOME"], "-e", "TMPDIR=" + env["TMPDIR"],
			"-w", appDir, "-p", "*:" + socketDir + "/", "--", exe}, command[1:]...)
	}
	names := slices.Sorted(maps.Keys(env))
	for _, name := range names {
		a.Envs = append(a.Envs, name+"="+env[name])
	}
	a.Executable = command
	if sandboxed {
		p, err := RuntimePolicy(appDir, k == staticApp, socketDir)
		if err != nil {
			return App{}, err
		}
		if writable {
			p = p.WithWritable(appDir)
		}
		// The app binds its own port, ports the kernel picks (bind to port 0;
		// dev workers and test servers do this), and REVERSE_BIN_BIND_TCP: its
		// code cannot choose another app's port, or Caddy's, to share with
		// SO_REUSEPORT. Port 0 adds nothing: Landlock does not govern autobind,
		// so listen() without bind() gets a kernel-picked port anyway. This
		// confines the running app, not its owner: .env chooses the ports, and
		// --as-app commands (dev sessions) bind as they please.
		if k != staticApp && !asApp {
			p.bindTCP = append([]string{"0"}, bindTCP...)
		}
		// Absolute paths, resolved with the detector's PATH: the command runs
		// with the app's env, and unshare would find landrun through the app's
		// PATH, letting an app substitute its own and run unsandboxed.
		landrun, err := absLookPath("landrun")
		if err != nil {
			return App{}, err
		}
		var rungvx string
		if gvx {
			if rungvx, err = absLookPath("rungvx"); err != nil {
				return App{}, err
			}
			// landrun execs it: wherever it is installed (make rungvx: GOPATH).
			p.readOnlyExec = append(p.readOnlyExec, rungvx)
			// rungvx maps executables from its cache: not on /run, which
			// is noexec. The service user's cache, out of the guest's reach.
			userCache, err := os.UserCacheDir()
			if err != nil {
				return App{}, err
			}
			cache, err := privateAppDir(filepath.Join(userCache, "reverse-bin", "gvx"), appDir)
			if err != nil {
				return App{}, err
			}
			p.readWrite = append(p.readWrite, cache)
			data, err := os.Stat(filepath.Join(appDir, "data")) // RuntimePolicy refused a symlink
			if command, err = gvxCommand(rungvx, appDir, socketDir, cache, err == nil && data.IsDir(), names, publish, command); err != nil {
				return App{}, err
			}
		}
		if isolation == isolateUnshare {
			// sh, not the app, is PID 1 of the namespace: PID 1 ignores
			// signals it has no handler for, so most apps would never see
			// reverse-bin's SIGTERM. Under landrun alone the app is
			// reverse-bin's process group leader and gets them itself.
			command = append([]string{"/bin/sh", "-c", `"$@"; exit $?`, "sh"}, command...)
		}
		a.Executable = Command(p, names, command)
		a.Executable[0] = landrun
		if isolation == isolateUnshare {
			unshare, err := absLookPath("unshare")
			if err != nil {
				return App{}, err
			}
			a.Executable = wrapPIDNamespace(unshare, a.Executable)
		}
		a.isolation = isolation
	}
	return a, nil
}

// appSocketDir returns a private directory of the app's own under staticRoot
// for sockets the sandbox serves.
func appSocketDir(appDir string) (string, error) {
	return privateAppDir(staticRoot, appDir)
}

// privateAppDir creates root/app-HASH, the app's own 0700 directory.
func privateAppDir(root, appDir string) (string, error) {
	sum := sha256.Sum256([]byte(filepath.Clean(appDir)))
	dir := filepath.Join(root, "app-"+hex.EncodeToString(sum[:])[:16])
	return dir, os.MkdirAll(dir, 0o700)
}

// absLookPath finds a sandbox tool on the detector's PATH, which must give an
// absolute path.
func absLookPath(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err == nil && !filepath.IsAbs(path) {
		err = fmt.Errorf("sandbox tools must resolve to absolute paths: %s", path)
	}
	return path, err
}

func wrapPIDNamespace(unshare string, command []string) []string {
	wrapped := []string{unshare, "--map-current-user", "--pid", "--fork", "--mount-proc", "--ipc", "--uts", "--kill-child", "--"}
	return append(wrapped, command...)
}

// staticServer runs Caddy with the JSON config in $1 on stdin, so no config
// file is written. Expansion results in a here-document are not expanded again.
const staticServer = "exec reverse-bin-caddy run --config - <<EOF\n$1\nEOF"

// staticConfig is what Caddy's file-server command builds for --listen and
// --root, plus one route first: paths with a segment starting with a dot
// (.env, .git/, editor and tool state) answer 404, except /.well-known/.
// Caddy matches the decoded, cleaned path, so %2e and .. do not get past it.
func staticConfig(listen, root string) (string, error) {
	type m = map[string]any
	server := m{
		"listen":              []string{listen},
		"read_header_timeout": 10 * time.Second,
		"idle_timeout":        30 * time.Second,
		"max_header_bytes":    10240,
		"routes": []m{
			{
				"match":    []m{{"path_regexp": m{"pattern": `(^|/)\.`}, "not": []m{{"path": []string{"/.well-known/*"}}}}},
				"handle":   []m{{"handler": "static_response", "status_code": 404}},
				"terminal": true,
			},
			{"handle": []m{
				{"handler": "encode", "encodings": m{"zstd": m{}, "gzip": m{}}, "prefer": []string{"zstd", "gzip"}},
				{"handler": "file_server", "root": root},
			}},
		},
	}
	b, err := json.Marshal(m{
		"admin": m{"disabled": true, "config": m{"persist": false}},
		"apps":  m{"http": m{"servers": m{"static": server}}},
	})
	return string(b), err
}

// kindCommand is the command for kind k; entry is a binary app's executable.
func kindCommand(k kind, env map[string]string, entry string) []string {
	switch k {
	case denoApp:
		return []string{"deno", "serve", "--watch", "--allow-all", "--host", env[KeyReverseBinHost], "--port", env[KeyReverseBinPort], "main.ts"}
	case binaryApp:
		return []string{"./" + entry}
	}
	return []string{"sh", "-c", env[KeyReverseBinCommand]}
}

// lookPathIn resolves name as execvp would with PATH=path in directory dir:
// a name with a slash is taken as is (relative to dir), any other is the first
// executable regular file in path's entries (relative ones under dir).
func lookPathIn(name, path, dir string) (string, error) {
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	if strings.Contains(name, "/") {
		return abs(name), nil
	}
	for _, d := range filepath.SplitList(path) {
		p := filepath.Join(abs(cmp.Or(d, ".")), name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: not found on the app's PATH %q", name, path)
}

func setDefault(env map[string]string, k, v string) {
	if _, ok := env[k]; !ok && v != "" {
		env[k] = v
	}
}

// detectKind returns the app's kind, and for static apps the root to serve,
// for binary apps the executable.
func detectKind(appDir string, env map[string]string) (kind, string, error) {
	if env[KeyReverseBinCommand] != "" {
		return explicitApp, "", nil
	}
	for _, c := range []struct {
		name string
		kind kind
		root string
	}{
		{"main.ts", denoApp, ""},
		{"index.html", staticApp, "."},
		{filepath.Join("dist", "index.html"), staticApp, "dist"},
	} {
		if ok, err := isFile(appDir, c.name); ok || err != nil {
			return c.kind, c.root, err
		}
	}
	exe, err := pickExecutable(appDir)
	if err != nil || exe != "" {
		return binaryApp, exe, err
	}
	return "", "", fmt.Errorf("no entry point (%s, main.ts, index.html, dist/index.html or an executable) in %s", KeyReverseBinCommand, appDir)
}

// pickExecutable returns the executable file at the top of appDir whose name
// is closest to appDir's (edit distance, case-insensitive, of the name before
// its first dot or of the whole name, whichever is smaller), or "" if there
// is none. Hidden files are skipped. A tie is an error, not a guess.
func pickExecutable(appDir string) (string, error) {
	root, err := os.OpenRoot(appDir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return "", err
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return "", err
	}
	want := strings.ToLower(filepath.Base(filepath.Clean(appDir)))
	best, bestDist, tied := "", 0, []string(nil)
	for _, name := range slices.Sorted(slices.Values(names)) {
		if strings.HasPrefix(name, ".") {
			continue
		}
		st, err := root.Stat(name) // a symlink out of appDir is an error
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
			continue
		}
		lower := strings.ToLower(name)
		stem, _, _ := strings.Cut(lower, ".")
		d := min(editDistance(stem, want), editDistance(lower, want))
		switch {
		case best == "" || d < bestDist:
			best, bestDist, tied = name, d, []string{name}
		case d == bestDist:
			tied = append(tied, name)
		}
	}
	if len(tied) > 1 {
		return "", fmt.Errorf("executables %s are equally close to %q; set %s", strings.Join(tied, ", "), want, KeyReverseBinCommand)
	}
	return best, nil
}

// editDistance is the Levenshtein distance between a and b, by byte.
func editDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(a); i++ {
		diag := row[0]
		row[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			diag, row[j] = row[j], min(row[j]+1, row[j-1]+1, diag+cost)
		}
	}
	return row[len(b)]
}

// isFile stats through os.Root: a symlink out of appDir is an error.
func isFile(appDir, name string) (bool, error) {
	root, err := os.OpenRoot(appDir)
	if err != nil {
		return false, err
	}
	defer root.Close()
	st, err := root.Stat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil && st.Mode().IsRegular(), err
}

var portSpec = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)

// parseBindTCP reads REVERSE_BIN_BIND_TCP: extra fixed TCP ports or ranges the
// app may bind, comma-separated. landrun checks the numbers' range. 0, which
// v0.4.0 needed for kernel-picked ports, is granted to every app now and is
// dropped here.
func parseBindTCP(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	var ports []string
	for p := range strings.SplitSeq(v, ",") {
		if !portSpec.MatchString(p) {
			return nil, fmt.Errorf("%s=%s: want ports or ranges like 9229,32000-32768", KeyReverseBinBindTCP, v)
		}
		if p != "0" {
			ports = append(ports, p)
		}
	}
	return ports, nil
}

// appSocket resolves SOCKET_PATH, which must stay inside appDir, and creates
// its directory: off-the-shelf servers bind but do not mkdir.
func appSocket(appDir, rel string) (string, error) {
	if !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%s must be a relative path inside the app directory", KeySocketPath)
	}
	// reverse-bin rejects braces in the address: Caddy would expand them.
	if strings.ContainsAny(rel, "{}") {
		return "", fmt.Errorf("%s must not contain braces", KeySocketPath)
	}
	root, err := os.OpenRoot(appDir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
		return "", fmt.Errorf("%s directory: %w", KeySocketPath, err)
	}
	return filepath.Join(appDir, rel), nil
}

func freePort(host string) (string, error) {
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return "", fmt.Errorf("pick a free port: %w", err)
	}
	defer l.Close()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port), nil
}

// setPublicHost sets REVERSE_BIN_PUBLIC_HOST from --public-host unless the
// app sets it. Apps serve it as https://HOST.
func setPublicHost(env map[string]string, flagHost string) error {
	host, ok := env[KeyReverseBinPublicHost]
	if !ok {
		host = flagHost
	}
	if host == "" {
		return nil
	}
	host = strings.ToLower(host)
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("public host must be host[:port] like app.example.com: %q", host)
	}
	env[KeyReverseBinPublicHost] = host
	return nil
}

// loadEnv reads APP/.env or decrypts APP/secrets.enc.json through os.Root, so
// a tenant's symlink to another app's files is an error.
func loadEnv(ctx context.Context, appDir string, sandboxed bool) (map[string]string, error) {
	root, err := os.OpenRoot(appDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	read := func(name string) ([]byte, error) {
		data, err := root.ReadFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return data, err
	}
	dotEnv, err := read(".env")
	if err != nil {
		return nil, err
	}
	secrets, err := read("secrets.enc.json")
	switch {
	case err != nil:
		return nil, err
	case dotEnv != nil && secrets != nil:
		return nil, errors.New("use .env or secrets.enc.json, not both")
	case secrets != nil:
		plain, err := decryptSOPS(ctx, secrets, sandboxed)
		if err != nil {
			return nil, fmt.Errorf("decrypt secrets.enc.json: %w", err)
		}
		return parseDotEnv(plain)
	}
	return parseDotEnv(dotEnv)
}

// decryptSOPS feeds ciphertext to sops on stdin, so sops opens no app path.
func decryptSOPS(ctx context.Context, ciphertext []byte, sandboxed bool) ([]byte, error) {
	sops, err := exec.LookPath("sops")
	if err != nil {
		return nil, err
	}
	argv := []string{sops, "decrypt", "--input-type", "json", "--output-type", "dotenv"}
	if sandboxed {
		key := os.Getenv("SOPS_AGE_KEY_FILE")
		var names []string
		if key != "" {
			names = []string{"SOPS_AGE_KEY_FILE"}
		}
		argv = Command(SOPSPolicy(sops, key), names, argv)
	}
	// Tenant metadata naming KMS makes sops retry for ~13s with every connect
	// denied; Caddy is waiting for the plan.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(ciphertext)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("sops timed out after 5s; does secrets.enc.json name non-age keys? %w", ctx.Err())
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func parseDotEnv(content []byte) (map[string]string, error) {
	env := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "export "))
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.HasPrefix(line, "#") {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		env[name] = value
	}
	if err := scanner.Err(); err != nil { // a line over 64 KiB: never drop the rest silently
		return nil, fmt.Errorf("env file: %w", err)
	}
	return env, nil
}
