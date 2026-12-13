package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets this test binary stand in for the packaged detector, so the
// e2e tests need no Go toolchain: CI cross-compiles the tests and runs them
// on another kernel. Run as reverse-bin-detector or rb-ssh, it sets the vars
// the package build sets with -ldflags -X from a linkvars file beside it,
// then runs main.
func TestMain(m *testing.M) {
	if b := filepath.Base(os.Args[0]); b == "reverse-bin-detector" || b == "rb-ssh" {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(os.Args[0]), "linkvars"))
		if err != nil {
			panic(err)
		}
		vars := map[string]*string{"version": &version, "staticRoot": &staticRoot, "uprootPath": &uprootPath, "sshAppsRoot": &sshAppsRoot, "sshPath": &sshPath, "sshAgeKeyFile": &sshAgeKeyFile, "isolationFile": &isolationFile}
		for line := range strings.Lines(string(data)) {
			k, v, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
			*vars[k] = v
		}
		main()
		os.Exit(0)
	}
	// The host's own isolation file never decides a test: no file, unshare,
	// unless a test sets one (setIsolation).
	isolationFile = "/nonexistent/reverse-bin/isolation"
	// gvx caches go to the user's cache dir; not the real one.
	cache, err := os.MkdirTemp("", "detector-test-cache")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_CACHE_HOME", cache)
	code := m.Run()
	os.RemoveAll(cache)
	os.Exit(code)
}

// linkDetector links this test binary as reverse-bin-detector and rb-ssh,
// with vars as their -ldflags -X values (see TestMain).
func linkDetector(t *testing.T, vars map[string]string) (bin, rbssh string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var linkvars strings.Builder
	for k, v := range vars {
		fmt.Fprintf(&linkvars, "%s=%s\n", k, v)
	}
	writeFile(t, filepath.Join(dir, "linkvars"), linkvars.String(), 0o644)
	bin, rbssh = filepath.Join(dir, "reverse-bin-detector"), filepath.Join(dir, "rb-ssh")
	if err := os.Symlink(exe, bin); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("reverse-bin-detector", rbssh); err != nil {
		t.Fatal(err)
	}
	return bin, rbssh
}

// buildBinary returns the detector with test paths and the TCP build-time
// opt-out (these tests don't need resocket-uproot), plus an rb-ssh symlink.
func buildBinary(t *testing.T, appsRoot string) (bin, rbssh string) {
	t.Helper()
	requireLandrun(t)
	return linkDetector(t, map[string]string{"staticRoot": t.TempDir(), "uprootPath": "", "sshAppsRoot": appsRoot, "sshPath": os.Getenv("PATH"), "isolationFile": isolationFile})
}

// forEachIsolation runs f in a subtest per isolation mode.
func forEachIsolation(t *testing.T, modes []string, f func(t *testing.T)) {
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			setIsolation(t, mode)
			if mode == isolateGvx {
				requireRungvx(t)
			}
			f(t)
		})
	}
}

// requireRungvx fails without rungvx, except where the runner says it has
// none (unkernel: REVERSE_BIN_TEST_NO_GVX=1) and lists the skips it allows.
func requireRungvx(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("rungvx"); err != nil {
		if os.Getenv("REVERSE_BIN_TEST_NO_GVX") == "1" {
			t.Skip("rungvx not installed")
		}
		t.Fatal("rungvx not installed: make rungvx")
	}
}

// startApp plans dir with bin and starts the App as reverse_bin does, in a
// process group of its own, until 200 from GET /. It returns the command and
// an HTTP client dialing the app.
func startApp(t *testing.T, bin, dir string) (*exec.Cmd, *http.Client) {
	t.Helper()
	out, err := exec.Command(bin, dir).Output()
	var a App
	if err == nil {
		err = json.Unmarshal(out, &a)
	}
	if err != nil {
		t.Fatalf("detector: %v\n%s", err, out)
	}
	cmd := exec.Command(a.Executable[0], a.Executable[1:]...)
	cmd.Dir, cmd.Env, cmd.SysProcAttr = a.WorkingDirectory, a.Envs, &syscall.SysProcAttr{Setpgid: true}
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	sock, _ := strings.CutPrefix(a.ReverseProxyTo, "unix/")
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", sock)
	}}}
	if !waitFor(func() bool {
		resp, err := client.Get("http://app/")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}) {
		t.Fatalf("no 200 from %s; app output:\n%s", a.ReverseProxyTo, logs.String())
	}
	return cmd, client
}

// TestGvxGuest serves an app under isolation gvx and checks what its guest
// gives it: data/ writable, absolute symlinks included (uv venvs), files
// owned by the host user;
// the app dir read-only; another app's dir absent; reverse-bin's SIGTERM
// reaching the app's own handler, its exit status passed back; and no
// rungvx process left once rungvx is SIGKILLed.
func TestGvxGuest(t *testing.T) {
	setIsolation(t, isolateGvx)
	requireRungvx(t)
	bin, _ := buildBinary(t, t.TempDir())
	other := appDir(t, map[string]string{"index.html": "other\n"})
	dir := appDir(t, map[string]string{"data/.keep": "", ".env": "REVERSE_BIN_COMMAND=exec python3 app.py\nOTHER=" + other + "\n", "app.py": `import http.server, os, signal, sys
def stop(*_):
    open("data/stopped", "w").close()
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
if not os.path.lexists("data/link"):
    os.symlink("/usr", "data/link")
open("data/owned", "w").close()
try:
    open("src", "w")
    src = "src-writable"
except OSError:
    src = "src-read-only"
open("data/checks", "w").write(" ".join([os.readlink("data/link"), str(os.path.isdir("data/link/bin")), src, "other-seen" if os.path.exists(os.environ["OTHER"]) else "other-absent"]))
http.server.ThreadingHTTPServer((os.environ["REVERSE_BIN_HOST"], int(os.environ["REVERSE_BIN_PORT"])), http.server.SimpleHTTPRequestHandler).serve_forever()
`})
	cmd, _ := startApp(t, bin, dir)
	if got, err := os.ReadFile(filepath.Join(dir, "data/checks")); string(got) != "/usr True src-read-only other-absent" {
		t.Errorf("guest checks = %q %v, want /usr True src-read-only other-absent", got, err)
	}
	if st, err := os.Stat(filepath.Join(dir, "data/owned")); err != nil || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		t.Errorf("data/owned not owned by the host user: %v", err)
	}
	// SIGTERM to the group, as reverse_bin stops apps: the app's handler runs.
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("app ignored SIGTERM")
	}
	if _, err := os.Stat(filepath.Join(dir, "data/stopped")); err != nil {
		t.Errorf("the app's SIGTERM handler did not run: %v", err)
	}
	if code := cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit status %d, want the app's 0", code)
	}

	// reverse_bin's last resort: SIGKILL. The process is rungvx itself
	// (detector and landrun exec'd); its guest and stubs die with it.
	cmd, _ = startApp(t, bin, dir)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if !waitFor(func() bool { return exec.Command("pgrep", "-f", "rungvx run .*"+regexp.QuoteMeta(dir)).Run() != nil }) {
		t.Fatal("a rungvx process survived SIGKILL")
	}
}

// waitFor polls cond for up to 30s: servers and sandboxes start
// asynchronously.
func waitFor(cond func() bool) bool {
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return false
}

// TestKindsServeHTTP runs the App the detector emits for each kind, as
// reverse_bin would (sandboxed, exact env, app dir), GETs / from its dial,
// and stops it with SIGTERM.
func TestKindsServeHTTP(t *testing.T) {
	forEachIsolation(t, []string{isolateUnshare, isolateLandrun, isolateGvx}, kindsServeHTTP)
}

func kindsServeHTTP(t *testing.T) {
	bin, _ := buildBinary(t, t.TempDir())
	if _, err := os.Stat("/usr/lib/reverse-bin/deno"); err == nil {
		t.Setenv("PATH", os.Getenv("PATH")+":/usr/lib/reverse-bin") // its deno, not its landrun
	}
	for name, files := range map[string]map[string]string{
		"explicit": {".env": "REVERSE_BIN_COMMAND=exec python3 -m http.server \"$REVERSE_BIN_PORT\" --bind \"$REVERSE_BIN_HOST\"\n", "data/.keep": ""},
		"deno":     {"main.ts": "export default { fetch: (r) => new Response(r.url) };\n", "data/.keep": ""},
		"static": {
			"index.html": "<h1>ok</h1>\n", ".env": "SECRET=x\n", ".git/config": "", "sub/.hidden": "",
			".well-known/security.txt": "ok\n",
		},
		"explicit on a stale socket": {
			".env":       "REVERSE_BIN_COMMAND=exec reverse-bin-caddy file-server --listen \"unix/$SOCKET_PATH\" --root .\nSOCKET_PATH=data/s.sock\n",
			"index.html": "ok\n", "data/.keep": "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := exec.LookPath("deno"); name == "deno" && err != nil {
				t.Skip("deno not installed")
			}
			// Static apps and the stale-socket case are served by the packaged Caddy.
			if _, err := exec.LookPath("reverse-bin-caddy"); (name == "static" || name == "explicit on a stale socket") && err != nil {
				t.Skip("reverse-bin-caddy not installed")
			}
			dir := appDir(t, files)
			if name == "explicit on a stale socket" {
				l, err := net.Listen("unix", filepath.Join(dir, "data/s.sock"))
				if err != nil {
					t.Fatal(err)
				}
				l.(*net.UnixListener).SetUnlinkOnClose(false)
				l.Close() // a previous instance's socket, left behind
			}
			out, err := exec.Command(bin, dir).Output()
			var a App
			if err == nil {
				err = json.Unmarshal(out, &a)
			}
			if err != nil {
				t.Fatalf("detector: %v\n%s", err, out)
			}
			cmd := exec.Command(a.Executable[0], a.Executable[1:]...)
			cmd.Dir, cmd.Env, cmd.SysProcAttr = a.WorkingDirectory, a.Envs, &syscall.SysProcAttr{Setpgid: true}
			var logs bytes.Buffer
			cmd.Stdout, cmd.Stderr = &logs, &logs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
			network, address := "tcp", a.ReverseProxyTo
			if strings.HasPrefix(a.ReverseProxyTo, "unix/") {
				network, address = "unix", a.ReverseProxyTo[5:]
			}
			client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, address)
			}}}
			// GET / through the app's dial address: it must serve 200.
			ok := waitFor(func() bool {
				resp, err := client.Get("http://app/")
				if err != nil {
					return false
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return resp.StatusCode == http.StatusOK
			})
			if !ok {
				t.Fatalf("no 200 from %s; app output:\n%s", a.ReverseProxyTo, logs.String())
			}
			status := func(path string) int {
				resp, err := client.Get("http://app" + path)
				if err != nil {
					t.Fatalf("GET %s: %v", path, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return resp.StatusCode
			}
			if name == "static" {
				// Dot paths are never served, encoded or nested; /.well-known/
				// is.
				for path, want := range map[string]int{
					"/.env": 404, "/%2eenv": 404, "/.git/config": 404, "/sub/.hidden": 404, "/sub/../.env": 404,
					"/.well-known/security.txt": 200, "/index.html": 200,
				} {
					if got := status(path); got != want {
						t.Errorf("GET %s = %d, want %d", path, got, want)
					}
				}
			}
			if name == "deno" {
				// Apps build links and auth origins from req.url, so deno
				// must hand them an http URL: on a unix socket it gives
				// http+unix://, whose origin is "null".
				resp, err := client.Get("http://app/x?y=1")
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if string(body) != "http://app/x?y=1" {
					t.Errorf("deno app saw req.url %q, want http://app/x?y=1", body)
				}
				return // deno serve --watch ignores SIGTERM; reverse_bin SIGKILLs it after its grace
			}
			// SIGTERM to the group, as reverse_bin stops apps: none of these
			// installs a handler, so it works only if the app is not PID 1.
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("app ignored SIGTERM")
			}
		})
	}
}

// TestAsApp checks --as-app and --as-app-dev: the command runs in the app's
// sandbox with exactly its env, source read-only (writable with -dev), data/
// writable, the exit status kept, and no sandbox left after a hangup.
// gvx runs sessions as landrun does.
func TestAsApp(t *testing.T) {
	forEachIsolation(t, []string{isolateUnshare, isolateLandrun}, asApp)
}

func asApp(t *testing.T) {
	bin, _ := buildBinary(t, t.TempDir())
	app := func() string {
		return appDir(t, map[string]string{"main.ts": "", "data/.keep": "", ".env": "CUSTOM=secret\n"})
	}
	run := func(mode, dir string, args ...string) (string, error) {
		out, err := exec.Command(bin, append([]string{mode, dir, "--"}, args...)...).Output()
		return string(out), err
	}
	dir := app()
	if out, err := run("--as-app", dir, "sh", "-c", `printf '%s|%s|%s|%s' "$CUSTOM" "$USER" "$HOME" "$PWD"`); err != nil || out != "secret||"+filepath.Join(dir, "data")+"|"+dir {
		t.Errorf("env and dir: %q %v", out, err)
	}
	if _, err := run("--as-app", app(), "sh", "-c", "exit 42"); err == nil || err.(*exec.ExitError).ExitCode() != 42 {
		t.Errorf("exit status: %v, want 42", err)
	}
	dir = app()
	if _, err := run("--as-app", dir, "touch", filepath.Join(dir, "src")); err == nil {
		t.Error("--as-app wrote the source")
	}
	if _, err := run("--as-app", dir, "touch", filepath.Join(dir, "data/x")); err != nil {
		t.Errorf("--as-app could not write data/: %v", err)
	}
	if _, err := run("--as-app-dev", dir, "touch", filepath.Join(dir, "src")); err != nil {
		t.Errorf("--as-app-dev could not write the source: %v", err)
	}
	// Its own .env is readable; another app's is not.
	if out, err := run("--as-app", dir, "cat", filepath.Join(dir, ".env")); err != nil || out != "CUSTOM=secret\n" {
		t.Errorf("--as-app could not read its own .env: %q %v", out, err)
	}
	if out, err := run("--as-app", dir, "cat", filepath.Join(app(), ".env")); err == nil {
		t.Errorf("--as-app read another app's .env: %q", out)
	}
	// A command's background child ends with the command, as with unshare's
	// PID 1 exit.
	bg := fmt.Sprintf("3601.%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = exec.Command("pkill", "-KILL", "-f", "^sleep "+regexp.QuoteMeta(bg)+"$").Run() })
	if out, err := run("--as-app", app(), "sh", "-c", "sleep "+bg+" & echo started"); err != nil || out != "started\n" {
		t.Fatalf("background child: %q %v", out, err)
	}
	if !waitFor(func() bool { return exec.Command("pgrep", "-f", "^sleep "+regexp.QuoteMeta(bg)+"$").Run() != nil }) {
		t.Error("background child outlived its --as-app command")
	}
	// A unique sleep duration identifies this test's sandboxed process.
	pattern := "^sleep " + regexp.QuoteMeta(fmt.Sprintf("3600.%06d", os.Getpid())) + "$"
	t.Cleanup(func() { _ = exec.Command("pkill", "-KILL", "-f", pattern).Run() })
	cmd := exec.Command(bin, "--as-app", app(), "--", "sleep", fmt.Sprintf("3600.%06d", os.Getpid()))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if !waitFor(func() bool { return exec.Command("pgrep", "-f", pattern).Run() == nil }) {
		t.Fatal("sandboxed sleep never started")
	}
	_ = cmd.Process.Signal(syscall.SIGHUP)
	_ = cmd.Wait()
	if !waitFor(func() bool { return exec.Command("pgrep", "-f", pattern).Run() != nil }) {
		t.Fatal("sandbox survived SIGHUP to --as-app")
	}
}

// TestRBSSH runs rb-ssh as sshd would: a one-shot command in the app's dev
// sandbox with PATH compiled in, git push updating the checkout, refusals,
// and the sandbox dying with its sshd parent.
// gvx runs sessions as landrun does.
func TestRBSSH(t *testing.T) {
	forEachIsolation(t, []string{isolateUnshare, isolateLandrun}, rBSSH)
}

func rBSSH(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "todo")
	writeFile(t, filepath.Join(dir, "main.ts"), "", 0o644)
	writeFile(t, filepath.Join(dir, "data/.keep"), "", 0o644)
	_, rbssh := buildBinary(t, root)
	run := func(env []string, args ...string) (string, string, error) {
		cmd := exec.Command(rbssh, args...)
		cmd.Env = append([]string{"PATH=/nonexistent", "TERM=xterm-test"}, env...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	stdout, stderr, err := run([]string{`SSH_ORIGINAL_COMMAND=printf '%s\n' "$HOME" "$TERM" "$PWD"; exit 3`}, "-c", "/usr/lib/reverse-bin/rb-ssh todo")
	if err == nil || err.(*exec.ExitError).ExitCode() != 3 || stdout != filepath.Join(dir, "data")+"\nxterm-test\n"+dir+"\n" {
		t.Errorf("one-shot: %q %v\n%s", stdout, err, stderr)
	}
	for name, args := range map[string][]string{"general shell": {"-c", "bash"}, "missing app": {"nope"}, "traversal": {".."}} {
		if _, stderr, err := run(nil, args...); err == nil || !strings.Contains(stderr, "rb-ssh:") {
			t.Errorf("%s: %v %q, want rb-ssh refusal", name, err, stderr)
		}
	}

	// git push over a stand-in for ssh updates the checkout (source writable).
	sshStub := filepath.Join(t.TempDir(), "ssh")
	writeFile(t, sshStub, "#!/bin/sh\nshift\nSSH_ORIGINAL_COMMAND=\"$*\" exec "+rbssh+" todo\n", 0o755)
	git := func(at string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = at
		cmd.Env = append(os.Environ(), "GIT_SSH_COMMAND="+sshStub, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git(dir, "init", "-q", "-b", "main")
	git(dir, "config", "receive.denyCurrentBranch", "updateInstead")
	git(dir, "add", "main.ts")
	git(dir, "commit", "-q", "-m", "init")
	clone := filepath.Join(t.TempDir(), "clone")
	git("", "clone", "-q", dir, clone)
	writeFile(t, filepath.Join(clone, "pushed.txt"), "pushed\n", 0o644)
	git(clone, "add", "pushed.txt")
	git(clone, "commit", "-q", "-m", "push")
	git(clone, "-c", "ssh.variant=simple", "push", "-q", "reverse-bin@host:.", "main")
	if got, err := os.ReadFile(filepath.Join(dir, "pushed.txt")); err != nil || string(got) != "pushed\n" {
		t.Errorf("pushed.txt = %q, %v", got, err)
	}

	// Without a PTY sshd sends no hangup on disconnect; its session process just exits.
	duration := fmt.Sprintf("3600.%d", time.Now().UnixNano())
	pattern := "^sleep " + regexp.QuoteMeta(duration) + "$"
	t.Cleanup(func() { _ = exec.Command("pkill", "-KILL", "-f", pattern).Run() })
	parent := exec.Command("sh", "-c", `"$0" todo; :`, rbssh)
	parent.Env = []string{"SSH_ORIGINAL_COMMAND=sleep " + duration}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	if !waitFor(func() bool { return exec.Command("pgrep", "-f", pattern).Run() == nil }) {
		t.Fatal("sandboxed sleep never started")
	}
	_ = parent.Process.Kill()
	_ = parent.Wait()
	if !waitFor(func() bool { return exec.Command("pgrep", "-f", pattern).Run() != nil }) {
		t.Fatal("sandbox survived its sshd parent")
	}
}

// TestVersion pins the --version format hosting's runtime check parses:
// "VERSION COMMIT DATE", the version first.
func TestVersion(t *testing.T) {
	bin, _ := linkDetector(t, map[string]string{"version": "1.2.3"})
	if out, err := exec.Command(bin, "--version").Output(); err != nil || string(out) != "1.2.3 unknown unknown\n" {
		t.Fatalf("--version = %q, %v", out, err)
	}
}

// TestBindOnlyOwnPort runs planned apps as reverse-bin would: a TCP app binds
// its own port and a kernel-picked one (port 0) but not another fixed port,
// unless REVERSE_BIN_BIND_TCP lists it; a socket app binds port 0 but no fixed
// port; outgoing TCP and UDP (as DNS uses) still work.
func TestBindOnlyOwnPort(t *testing.T) {
	bin, _ := buildBinary(t, t.TempDir())
	peer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	other := freeTestPort(t)
	script := `import os, socket
def bind(p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try: s.bind(("127.0.0.1", int(p))); return "ok"
    except OSError as e: return "denied" if e.errno == 13 else str(e)
socket.create_connection(("127.0.0.1", int(os.environ["PEER"])), timeout=5).close()
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"q", ("127.0.0.1", int(os.environ["UDP"])))
own = os.environ.get("REVERSE_BIN_PORT")
print(bind(own) if own else "-", bind(0), bind(os.environ["OTHER"]), "out-ok")`
	for extra, want := range map[string]string{
		"":                                     "ok ok denied out-ok",
		"REVERSE_BIN_BIND_TCP=" + other + "\n": "ok ok ok out-ok",
		"SOCKET_PATH=data/s.sock\n":            "- ok denied out-ok",
	} {
		dir := appDir(t, map[string]string{"app.py": script, "data/.keep": "", ".env": "REVERSE_BIN_COMMAND=exec python3 app.py\n" + extra +
			fmt.Sprintf("PEER=%d\nUDP=%d\nOTHER=%s\n", peer.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port, other)})
		out, err := exec.Command(bin, dir).Output()
		var a App
		if err == nil {
			err = json.Unmarshal(out, &a)
		}
		if err != nil {
			t.Fatalf("detector: %v\n%s", err, out)
		}
		cmd := exec.Command(a.Executable[0], a.Executable[1:]...)
		cmd.Dir, cmd.Env = a.WorkingDirectory, a.Envs
		var stderr bytes.Buffer
		cmd.Stderr = &stderr // shown on failure
		got, err := cmd.Output()
		if strings.TrimSpace(string(got)) != want {
			t.Errorf("%q: app printed %q (%v), want %q\n%s", extra, got, err, want, stderr.Bytes())
		}
	}
}

func freeTestPort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

// TestRBSSHAgeKeyIsCompiledIn: rb-ssh decrypts an app's secrets with its
// compiled-in age key, not one the SSH session names.
func TestRBSSHAgeKeyIsCompiledIn(t *testing.T) {
	landrun := requireLandrun(t)
	root, bin := t.TempDir(), t.TempDir()
	compiled, client := filepath.Join(t.TempDir(), "age.key"), filepath.Join(t.TempDir(), "age.key")
	writeFile(t, compiled, "compiled\n", 0o600)
	writeFile(t, client, "client\n", 0o600)
	writeFile(t, filepath.Join(root, "todo", "main.ts"), "", 0o644)
	writeFile(t, filepath.Join(root, "todo", "secrets.enc.json"), "{}\n", 0o644)
	// A fake sops that reports which key file it was given.
	writeFile(t, filepath.Join(bin, "sops"), "#!/bin/sh\ncat >/dev/null\necho \"KEYFILE=$SOPS_AGE_KEY_FILE\"\n", 0o755)
	_, rbssh := linkDetector(t, map[string]string{
		"staticRoot": t.TempDir(), "sshAppsRoot": root, "sshAgeKeyFile": compiled,
		"sshPath": bin + ":" + filepath.Dir(landrun) + ":/usr/bin:/bin",
	})
	cmd := exec.Command(rbssh, "todo")
	cmd.Env = []string{"PATH=/nonexistent", "SOPS_AGE_KEY_FILE=" + client, `SSH_ORIGINAL_COMMAND=printf %s "$KEYFILE"`}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if out, err := cmd.Output(); err != nil || string(out) != compiled {
		t.Fatalf("app saw key file %q (%v), want %q\n%s", out, err, compiled, stderr.Bytes())
	}
}

// TestPlanReportsSOPSFailure: when sops fails, the detector says why and
// exits 1; only --as-app passes on its command's own exit status.
func TestPlanReportsSOPSFailure(t *testing.T) {
	bin, _ := buildBinary(t, t.TempDir())
	fake := t.TempDir()
	writeFile(t, filepath.Join(fake, "sops"), "#!/bin/sh\necho 'no age key' >&2\nexit 128\n", 0o755)
	cmd := exec.Command(bin, "--no-runtime-sandbox", appDir(t, map[string]string{"main.ts": "", "secrets.enc.json": "{}\n"}))
	cmd.Env = append(os.Environ(), "PATH="+fake+":"+os.Getenv("PATH"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if code := cmd.ProcessState.ExitCode(); err == nil || code != 1 || !strings.Contains(stderr.String(), "decrypt secrets.enc.json") || !strings.Contains(stderr.String(), "no age key") {
		t.Fatalf("exit %d, stderr %q; want 1 and the sops error", code, stderr.String())
	}
}
