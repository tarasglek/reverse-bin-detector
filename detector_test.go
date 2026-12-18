package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// appDir makes an app directory holding files (name -> content; a name
// ending in "*" is executable, the star dropped).
func appDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		mode := os.FileMode(0o644)
		if before, ok := strings.CutSuffix(name, "*"); ok {
			name, mode = before, 0o755
		}
		writeFile(t, filepath.Join(dir, name), content, mode)
	}
	return dir
}

// setStaticRoot points staticRoot at a temp dir until the test ends.
func setStaticRoot(t *testing.T) {
	t.Helper()
	old := staticRoot
	staticRoot = t.TempDir()
	t.Cleanup(func() { staticRoot = old })
}

// useTCP tests builds that opt out with -X main.uprootPath=.
func useTCP(t *testing.T) {
	t.Helper()
	old := uprootPath
	uprootPath = ""
	t.Cleanup(func() { uprootPath = old })
}

func setSocketRoot(t *testing.T) {
	t.Helper()
	old := socketRoot
	socketRoot = t.TempDir()
	t.Cleanup(func() { socketRoot = old })
}

func planOf(t *testing.T, dir string) (App, error) {
	t.Helper()
	useTCP(t)
	setStaticRoot(t)
	return plan(context.Background(), dir, "", false, nil, false)
}

// appEnv turns an App's KEY=value list into a map.
func appEnv(a App) map[string]string {
	env := map[string]string{}
	for _, kv := range a.Envs {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	return env
}

// TestKinds pins which entry point wins and the command each kind runs.
func TestKinds(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string // "" entries are not compared (ports, socket paths)
	}{
		"explicit beats all":       {map[string]string{".env": "REVERSE_BIN_COMMAND=./run\n", "main.ts": ""}, []string{"sh", "-c", "./run"}},
		"deno beats static":        {map[string]string{"main.ts": "", "index.html": ""}, []string{"deno", "serve", "--watch", "--allow-all", "--host", "127.0.0.1", "--port", "", "main.ts"}},
		"static beats executables": {map[string]string{"main.py*": "", "index.html": ""}, []string{"sh", "-c", staticServer, "sh", ""}},
		"executable, last resort":  {map[string]string{"server*": "", "README": "", "data/x*": ""}, []string{"./server"}},
		"dist":                     {map[string]string{"dist/index.html": ""}, []string{"sh", "-c", staticServer, "sh", ""}},
	} {
		a, err := planOf(t, appDir(t, tc.files))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := append([]string(nil), a.Executable...)
		for i, w := range tc.want {
			if w == "" && i < len(got) {
				got[i] = ""
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: executable = %q, want %q", name, a.Executable, tc.want)
		}
	}
	if _, err := planOf(t, t.TempDir()); err == nil || !strings.Contains(err.Error(), "no entry point") {
		t.Errorf("empty dir: err = %v, want no entry point", err)
	}
}

// TestPickExecutable pins which executable a binary app runs: the one closest
// to the app dir's name, by its name before the first dot or its whole name;
// hidden and non-executable files and subdirectories never count, and a tie
// fails instead of guessing.
func TestPickExecutable(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string // "" with wantErr: the error must name the tie
	}{
		"closest stem wins":       {map[string]string{"myapp.x86_64*": "", "migrate*": ""}, "myapp.x86_64"},
		"case-insensitive":        {map[string]string{"MyApp*": "", "tool*": ""}, "MyApp"},
		"whole name can be close": {map[string]string{"my.app*": "", "zzzzz*": ""}, "my.app"},
		"only executables":        {map[string]string{"myapp": "", "other*": ""}, "other"},
		"hidden skipped":          {map[string]string{".myapp*": "", "other*": ""}, "other"},
		"subdirs skipped":         {map[string]string{"myapp/x*": "", "other*": ""}, "other"},
	} {
		parent := appDir(t, nil)
		dir := filepath.Join(parent, "myapp")
		for f, content := range tc.files {
			mode := os.FileMode(0o644)
			if before, ok := strings.CutSuffix(f, "*"); ok {
				f, mode = before, 0o755
			}
			writeFile(t, filepath.Join(dir, f), content, mode)
		}
		if got, err := pickExecutable(dir); err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v; want %q", name, got, err, tc.want)
		}
	}
	// A tie between equally close names is an error naming both.
	dir := filepath.Join(appDir(t, map[string]string{"myapp/qq.sh*": "", "myapp/zzzzz*": ""}), "myapp")
	if got, err := pickExecutable(dir); err == nil || !strings.Contains(err.Error(), "qq.sh, zzzzz") {
		t.Errorf("tie: got %q, %v; want an error naming qq.sh, zzzzz", got, err)
	}
	// Nothing executable: no binary app.
	if got, err := pickExecutable(appDir(t, map[string]string{"notes.txt": ""})); err != nil || got != "" {
		t.Errorf("none: got %q, %v; want \"\"", got, err)
	}
}

// TestLookPathIn pins command resolution for uproot as execvp does it: a
// slash means a path (relative to the app dir), otherwise the first
// executable on PATH, whose relative entries are under the app dir.
func TestLookPathIn(t *testing.T) {
	dir := appDir(t, map[string]string{"bin/tool*": "", "lib/tool": "", "app.bin*": ""})
	for _, tc := range []struct{ name, path, want string }{
		{"./app.bin", "", dir + "/app.bin"},                // relative path, not searched
		{"/abs/x", "", "/abs/x"},                           // absolute path, as is
		{"tool", "lib:bin", dir + "/bin/tool"},             // lib/tool is not executable
		{"tool", dir + "/bin:/usr/bin", dir + "/bin/tool"}, // absolute entry
		{"app.bin", ":/usr/bin", dir + "/app.bin"},         // empty entry is the app dir
	} {
		if got, err := lookPathIn(tc.name, tc.path, dir); err != nil || got != tc.want {
			t.Errorf("lookPathIn(%q, %q) = %q, %v; want %q", tc.name, tc.path, got, err, tc.want)
		}
	}
	// Not found is an error naming the PATH searched.
	if _, err := lookPathIn("nope", "bin", dir); err == nil || !strings.Contains(err.Error(), `"bin"`) {
		t.Errorf("missing command: err = %v, want one naming PATH \"bin\"", err)
	}
}

// TestTransport pins the address handling, as in v0.1.22: TCP with a free
// port in REVERSE_BIN_PORT unless the app sets it, a SOCKET_PATH app with its
// directory created and its stale socket removed inside the command, static
// apps on a managed socket.
func TestTransport(t *testing.T) {
	a, err := planOf(t, appDir(t, map[string]string{"main.ts": ""}))
	env := appEnv(a)
	if _, port, _ := net.SplitHostPort(a.ReverseProxyTo); err != nil || env["REVERSE_BIN_PORT"] != port || env["REVERSE_BIN_HOST"] != "127.0.0.1" || port == "" {
		t.Fatalf("TCP opt-out: %q env %v err %v", a.ReverseProxyTo, env, err)
	}
	a, _ = planOf(t, appDir(t, map[string]string{"main.ts": "", ".env": "REVERSE_BIN_PORT=9001\nREVERSE_BIN_HOST=0.0.0.0\n"}))
	if a.ReverseProxyTo != "127.0.0.1:9001" || appEnv(a)["REVERSE_BIN_HOST"] != "0.0.0.0" {
		t.Fatalf("app's port/host: %q env %v; want 127.0.0.1:9001 (canonical) and the host kept", a.ReverseProxyTo, a.Envs)
	}
	dir := appDir(t, map[string]string{".env": "REVERSE_BIN_COMMAND=./srv\nSOCKET_PATH=data/run/s.sock\n"})
	a, err = planOf(t, dir)
	want := []string{"sh", "-c", `rm -f -- "$SOCKET_PATH" && exec "$@"`, "sh", "sh", "-c", "./srv"}
	if err != nil || a.ReverseProxyTo != "unix/"+filepath.Join(dir, "data/run/s.sock") || !reflect.DeepEqual(a.Executable, want) {
		t.Fatalf("SOCKET_PATH: %q executable %q err %v", a.ReverseProxyTo, a.Executable, err)
	}
	if st, err := os.Stat(filepath.Join(dir, "data/run")); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("socket directory not created private (0700): %v %v", st.Mode(), err)
	}
	a, err = planOf(t, appDir(t, map[string]string{"index.html": ""}))
	if err != nil || !strings.HasPrefix(a.ReverseProxyTo, "unix/"+staticRoot+"/app-") || !strings.HasSuffix(a.ReverseProxyTo, "/reverse-bin.sock") || !strings.Contains(a.Executable[4], `"listen":["unix/`+a.ReverseProxyTo[5:]+`"]`) {
		t.Fatalf("static: %q executable %q err %v", a.ReverseProxyTo, a.Executable, err)
	}
	for name, env := range map[string]string{
		"socket outside app": "REVERSE_BIN_COMMAND=x\nSOCKET_PATH=../s.sock\n",
		"socket and TCP":     "REVERSE_BIN_COMMAND=x\nSOCKET_PATH=s.sock\nREVERSE_BIN_PORT=1\n",
		"deno on a socket":   "SOCKET_PATH=s.sock\n",
		"static on a socket": "SOCKET_PATH=s.sock\n",
		"unknown key":        "REVERSE_BIN_COMMAND=x\nREVERSE_BIN_PROT=1\n",
		"bad status":         "REVERSE_BIN_COMMAND=x\nREVERSE_BIN_HEALTH_STATUS=ok\n",
		"bad public host":    "REVERSE_BIN_COMMAND=x\nREVERSE_BIN_PUBLIC_HOST=a/b\n",
	} {
		files := map[string]string{".env": env}
		switch name {
		case "deno on a socket":
			files["main.ts"] = ""
		case "static on a socket":
			files["index.html"] = ""
		}
		if _, err := planOf(t, appDir(t, files)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// TestEnvAndHealth pins what the app gets: its env file, defaults it did not
// set, the public host (the app's own wins), and connect-only readiness
// unless the app supplies a health path.
func TestEnvAndHealth(t *testing.T) {
	dir := appDir(t, map[string]string{"main.ts": "", ".env": "A='x y'\n# c\nHOME=/h\nREVERSE_BIN_HEALTH_METHOD=get\nREVERSE_BIN_HEALTH_STATUS=2xx\n"})
	useTCP(t)
	a, err := plan(context.Background(), dir, "Demo.Example.test", false, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"A": "x y", "HOME": "/h", "TMPDIR": "data", "REVERSE_BIN_PUBLIC_HOST": "demo.example.test"} {
		if got := appEnv(a)[k]; got != want {
			t.Errorf("env %s = %q, want %q", k, got, want)
		}
	}
	if a.HealthPath != "" || a.HealthMethod != "GET" || a.HealthStatus != 2 {
		t.Errorf("health path %q method %q status %d, want empty path, GET, 2", a.HealthPath, a.HealthMethod, a.HealthStatus)
	}
	writeFile(t, filepath.Join(dir, ".env"), "REVERSE_BIN_HEALTH_PATH=\nREVERSE_BIN_PUBLIC_HOST=own.test\n", 0o644)
	a, _ = plan(context.Background(), dir, "flag.test", false, nil, false)
	if env := appEnv(a); a.HealthPath != "" || env["REVERSE_BIN_PUBLIC_HOST"] != "own.test" || env["HOME"] != filepath.Join(dir, "data") {
		t.Errorf("empty health path / own public host / default HOME: %q %v", a.HealthPath, a.Envs)
	}
}

// TestLoadEnv pins the env sources: sops gets ciphertext on stdin, a
// leading "export " is ignored, an over-long line is an error rather than a
// silently truncated env, both sources at once is an error, and a symlink to
// another app's files is an error rather than a read or a "missing".
func TestLoadEnv(t *testing.T) {
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "sops"), "#!/bin/sh\n[ \"$*\" = 'decrypt --input-type json --output-type dotenv' ] || exit 9\nread -r l\n[ \"$l\" = '{\"sops\":1}' ] || exit 8\necho SECRET=from-sops\n", 0o755)
	t.Setenv("PATH", bin)
	env, err := loadEnv(context.Background(), appDir(t, map[string]string{"secrets.enc.json": `{"sops":1}` + "\n"}), false)
	if err != nil || env["SECRET"] != "from-sops" {
		t.Fatalf("sops: %v %v", env, err)
	}
	env, err = loadEnv(context.Background(), appDir(t, map[string]string{".env": "export A=1\n  export B = 2\n"}), false)
	if err != nil || env["A"] != "1" || env["B"] != "2" {
		t.Fatalf("export prefix: %v %v", env, err)
	}
	if env, err := loadEnv(context.Background(), appDir(t, map[string]string{".env": "A=" + strings.Repeat("x", 70<<10) + "\nB=1\n"}), false); err == nil {
		t.Fatalf("over-long line: loaded %d keys, want an error", len(env))
	}
	if _, err := loadEnv(context.Background(), appDir(t, map[string]string{".env": "", "secrets.enc.json": "{}"}), false); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("two sources: %v", err)
	}
	other := appDir(t, map[string]string{"victim": "SECRET=other\n"})
	for _, name := range []string{".env", "secrets.enc.json"} {
		dir := t.TempDir()
		if err := os.Symlink(filepath.Join(other, "victim"), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		if env, err := loadEnv(context.Background(), dir, false); err == nil {
			t.Fatalf("%s symlink: loaded %v, want error", name, env)
		}
	}
}

// TestSOPSUnderLandrun runs the production path: sops confined by landrun,
// ciphertext on stdin, the age key readable by name; nothing else writable
// or readable, and no TCP or UDP even to loopback.
func TestSOPSUnderLandrun(t *testing.T) {
	landrun := requireLandrun(t)
	bin, escape, key := t.TempDir(), filepath.Join(t.TempDir(), "escape"), filepath.Join(t.TempDir(), "age.key")
	writeFile(t, key, "AGE-SECRET-KEY-TEST\n", 0o600)
	other := filepath.Join(appDir(t, map[string]string{".env": "SECRET=x\n"}), ".env")
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	// NET is "denied,denied" only if Landlock refuses both connects.
	netProbe := `import socket,sys
r=[]
for t,p in ((socket.SOCK_STREAM,int(sys.argv[1])),(socket.SOCK_DGRAM,int(sys.argv[2]))):
    try:
        s=socket.socket(socket.AF_INET,t); s.connect(("127.0.0.1",p)); s.send(b"x"); r.append("open")
    except PermissionError:
        r.append("denied")
print(",".join(r))`
	sops := fmt.Sprintf("#!/bin/sh\nread -r l\ntouch %s || true\n"+
		// No /dev grant: capture, as a redirect to /dev/null would fail anyway.
		"x=$(cat %s 2>&1); [ \"$x\" = SECRET=x ] && echo READ=open || echo READ=denied\n"+
		"echo \"NET=$(python3 -c '%s' %d %d)\"\n"+
		"echo \"KEY=$(cat \"$SOPS_AGE_KEY_FILE\")\"\necho \"IN=$l\"\n"+
		"echo \"LEAK=$HOME$USER$SSH_AUTH_SOCK\"\n",
		escape, other, netProbe, tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port)
	writeFile(t, filepath.Join(bin, "sops"), sops, 0o755)
	t.Setenv("PATH", bin+":"+filepath.Dir(landrun)+":/usr/bin:/bin")
	t.Setenv("SOPS_AGE_KEY_FILE", key)
	t.Setenv("SSH_AUTH_SOCK", "/run/agent.sock") // HOME and USER are set too
	useTCP(t)
	// Through plan: a sandboxed app's secrets are decrypted sandboxed.
	a, err := plan(context.Background(), appDir(t, map[string]string{"main.ts": "", "secrets.enc.json": `{"sops":1}` + "\n"}), "", true, nil, false)
	env := appEnv(a)
	if err != nil || env["KEY"] != "AGE-SECRET-KEY-TEST" || env["IN"] != `{"sops":1}` {
		t.Fatalf("env %v err %v", env, err)
	}
	if env["NET"] == "" {
		t.Fatal("NET empty: the probe needs python3 in /usr/bin or /bin")
	}
	if env["LEAK"] != "" {
		t.Fatalf("sops got HOME, USER or SSH_AUTH_SOCK: %q", env["LEAK"])
	}
	if env["READ"] != "denied" || env["NET"] != "denied,denied" {
		t.Fatalf("sops reached another app's file or the network: READ=%q NET=%q", env["READ"], env["NET"])
	}
	if _, err := os.Stat(escape); err == nil {
		t.Fatal("sops wrote outside its sandbox")
	}
}

// stubRungvx puts a rungvx on PATH if there is none: plan only looks it up.
func stubRungvx(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("rungvx"); err == nil {
		return
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "rungvx"), "#!/bin/sh\nexit 1\n", 0o755)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

// setIsolation makes plan and the linked detector (see buildBinary) read mode
// from a test isolation file.
func setIsolation(t *testing.T, mode string) {
	t.Helper()
	old := isolationFile
	isolationFile = filepath.Join(t.TempDir(), "isolation")
	writeFile(t, isolationFile, mode+"\n", 0o644)
	t.Cleanup(func() { isolationFile = old })
}

// TestReadIsolation: no file means unshare; the file names one mode; any
// other content (empty, a typo, a mode this build lacks) fails closed.
func TestReadIsolation(t *testing.T) {
	if mode, err := readIsolation(); mode != isolateUnshare || err != nil { // TestMain: no file
		t.Errorf("no file: %q %v, want unshare", mode, err)
	}
	for content, want := range map[string]string{"unshare": isolateUnshare, " landrun": isolateLandrun, "gvx": isolateGvx, "": "", "Landrun": "", "gvisor": "", "landrun unshare": ""} {
		t.Run(content, func(t *testing.T) {
			setIsolation(t, content)
			mode, err := readIsolation()
			if mode != want || (err != nil) != (want == "") {
				t.Errorf("%q: %q %v, want %q", content, mode, err, want)
			}
		})
	}
}

func requireLandrun(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("landrun")
	if err != nil {
		t.Fatal("landrun not installed: make landrun")
	}
	requireLandlock(t)
	return path
}

// requireLandlock and requireLandrun fail, never skip: on a kernel below
// MinLandlockABI or without landrun the sandbox tests would not run, and a
// sandbox regression would pass unnoticed.
func requireLandlock(t *testing.T) {
	t.Helper()
	if err := RequireLandlock(); err != nil {
		t.Fatal(err)
	}
}

// contractJSON is a detector App with every field set, as json.Marshal writes
// it. caddy-reverse-bin's TestDetectorContract decodes this exact string; a
// field renamed on either side breaks one of the two tests.
const contractJSON = `{"executable":["unshare","--","sh","-c","./srv"],"working_directory":"/apps/a","envs":["HOME=/apps/a/data","REVERSE_BIN_PORT=9001"],"reverse_proxy_to":"127.0.0.1:9001","health_method":"GET","health_path":"/h","health_status":2}`

// TestContract pins the JSON the plugin decodes.
// TestGlibcUnsecureEnv: every variable glibc 2.41 drops for setuid programs
// (UNSECURE_ENVVARS, sysdeps/generic/unsecvars.h) is refused in an app's env,
// except the ones apps set for themselves that nothing before the sandbox
// reads.
func TestGlibcUnsecureEnv(t *testing.T) {
	setSocketRoot(t)
	allowed := []string{"TMPDIR", "TZDIR", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS", "RESOLV_HOST_CONF",
		"MALLOC_ARENA_MAX", "MALLOC_ARENA_TEST", "MALLOC_MMAP_MAX_", "MALLOC_MMAP_THRESHOLD_",
		"MALLOC_PERTURB_", "MALLOC_TOP_PAD_", "MALLOC_TRIM_THRESHOLD_"}
	for _, name := range []string{"GCONV_PATH", "GETCONF_DIR", "GLIBC_TUNABLES", "HOSTALIASES",
		"LD_AUDIT", "LD_BIND_NOT", "LD_BIND_NOW", "LD_DEBUG", "LD_DEBUG_OUTPUT", "LD_DYNAMIC_WEAK",
		"LD_LIBRARY_PATH", "LD_ORIGIN_PATH", "LD_PRELOAD", "LD_PROFILE", "LD_SHOW_AUXV", "LD_VERBOSE",
		"LD_WARN", "LOCALDOMAIN", "LOCPATH", "MALLOC_ARENA_MAX", "MALLOC_ARENA_TEST", "MALLOC_MMAP_MAX_",
		"MALLOC_MMAP_THRESHOLD_", "MALLOC_PERTURB_", "MALLOC_TOP_PAD_", "MALLOC_TRACE",
		"MALLOC_TRIM_THRESHOLD_", "NIS_PATH", "NLSPATH", "RESOLV_HOST_CONF", "RES_OPTIONS", "TMPDIR", "TZDIR"} {
		dir := appDir(t, map[string]string{".env": "REVERSE_BIN_COMMAND=./srv\n" + name + "=x\n"})
		_, err := plan(context.Background(), dir, "", false, nil, false)
		if refused, want := err != nil, !slices.Contains(allowed, name); refused != want || refused && !strings.Contains(err.Error(), name+" would act before the sandbox") {
			t.Errorf("%s: refused = %v (%v), want %v", name, refused, err, want)
		}
	}
}

func TestContract(t *testing.T) {
	out, err := json.Marshal(App{Executable: []string{"unshare", "--", "sh", "-c", "./srv"}, WorkingDirectory: "/apps/a",
		Envs: []string{"HOME=/apps/a/data", "REVERSE_BIN_PORT=9001"}, ReverseProxyTo: "127.0.0.1:9001",
		HealthMethod: "GET", HealthPath: "/h", HealthStatus: 2})
	if err != nil || string(out) != contractJSON {
		t.Errorf("App marshals to\n%s\nwant\n%s", out, contractJSON)
	}
}

// TestPlanInvariants plans, sandboxed as in production, every combination of
// entry point and listener/health settings, and checks what must hold for any
// app: exactly the invalid combinations fail, including glibc variables that
// would act in unshare before the sandbox; the command starts with an
// absolute unshare --pid --kill-child, then an absolute landrun, then the sh
// PID 1, even when the app sets a hostile PATH; a static app gets no network;
// any other app binds exactly kernel-picked ports (0), its own port if it
// listens on TCP, and REVERSE_BIN_BIND_TCP, with no --restrict-bind-tcp; Caddy dials only loopback or a socket inside the app dir or the
// static root.
// TestAsAppBindsFreely: a command run with --as-app (a dev session) is not
// bind-restricted; the app's own plan is. The rule confines the running app,
// not its owner.
func TestAsAppBindsFreely(t *testing.T) {
	requireLandlock(t)
	setSocketRoot(t)
	dir := appDir(t, map[string]string{".env": "REVERSE_BIN_COMMAND=./srv\n"})
	for command, wantBinds := range map[string]bool{"": true, "sh": false} {
		var cmd []string
		if command != "" {
			cmd = []string{command}
		}
		a, err := plan(context.Background(), dir, "", true, cmd, false)
		if err != nil {
			t.Fatal(err)
		}
		if binds := slices.Contains(a.Executable, "--bind-tcp"); binds != wantBinds {
			t.Errorf("command %q: --bind-tcp present = %v, want %v: %q", command, binds, wantBinds, a.Executable)
		}
	}
}

func TestPlanInvariants(t *testing.T) {
	requireLandlock(t)
	entries := map[string]map[string]string{
		"explicit": {".env": "REVERSE_BIN_COMMAND=./srv\n"},
		"deno":     {"main.ts": ""},
		"static":   {"index.html": ""},
		"dist":     {"dist/index.html": ""},
		"none":     {},
	}
	settings := map[string]struct {
		env     string
		mustErr bool
	}{
		"defaults":            {"", false},
		"path hijack":         {"PATH=/nonexistent\n", false},
		"tcp":                 {"REVERSE_BIN_HOST=0.0.0.0\nREVERSE_BIN_PORT=9001\n", false},
		"tcp remote":          {"REVERSE_BIN_HOST=10.0.0.5\nREVERSE_BIN_PORT=9001\n", true},
		"socket":              {"SOCKET_PATH=data/s.sock\n", false},
		"socket escapes":      {"SOCKET_PATH=../s.sock\n", true},
		"socket absolute":     {"SOCKET_PATH=/tmp/s.sock\n", true},
		"socket and tcp":      {"SOCKET_PATH=data/s.sock\nREVERSE_BIN_PORT=9001\n", true},
		"socket brace":        {"SOCKET_PATH=data/{http.request.header.X}.sock\n", true},
		"unknown key":         {"REVERSE_BIN_PROT=9001\n", true},
		"loader preload":      {"LD_PRELOAD=/x.so\n", true},
		"loader library path": {"LD_LIBRARY_PATH=/x\n", true},
		"gconv":               {"GCONV_PATH=/x\n", true},
		"tunables":            {"GLIBC_TUNABLES=glibc.malloc.check=3\n", true},
		"malloc tunable":      {"MALLOC_ARENA_MAX=2\n", false},
		"malloc trace":        {"MALLOC_TRACE=/x\n", true},
		"locale path":         {"LOCPATH=/x\n", true},
		"message catalogs":    {"NLSPATH=/x/%N\n", true},
		"tmpdir":              {"TMPDIR=data/tmp\n", false},
		"tzdir":               {"TZDIR=/usr/share/zoneinfo\n", false},
		"resolver options":    {"RES_OPTIONS=ndots:1\nLOCALDOMAIN=example.test\n", false},
		"health":              {"REVERSE_BIN_HEALTH_METHOD=get\nREVERSE_BIN_HEALTH_PATH=/h\nREVERSE_BIN_HEALTH_STATUS=2xx\n", false},
		"health status bogus": {"REVERSE_BIN_HEALTH_STATUS=ok\n", true},
		"bind extra":          {"REVERSE_BIN_PORT=9001\nREVERSE_BIN_BIND_TCP=9229,32000-32010\n", false},
		"socket bind extra":   {"SOCKET_PATH=data/s.sock\nREVERSE_BIN_BIND_TCP=9229\n", false},
		"bind bogus":          {"REVERSE_BIN_BIND_TCP=9229;rm\n", true},
		"bind all":            {"REVERSE_BIN_BIND_TCP=0-65535,\n", true},
		"bind zero":           {"REVERSE_BIN_BIND_TCP=0\n", false},
		"bind extra and zero": {"REVERSE_BIN_BIND_TCP=0,9229\n", false},
		"gvx setting":         {"GVX_DEBUG_LOG=/tmp/x\n", true},
		"socket repeated":     {"SOCKET_PATH=data/s.sock\nNITRO_UNIX_SOCKET=data/s.sock\n", false},
	}
	for _, mode := range []string{isolateUnshare, isolateLandrun, isolateGvx} {
		for en, files := range entries {
			for sn, s := range settings {
				t.Run(mode+"/"+en+"/"+sn, func(t *testing.T) {
					setIsolation(t, mode)
					static := en == "static" || en == "dist"
					// gvx moves the socket, so a second key naming it would be stale.
					wantErr := s.mustErr || en == "none" || sn == "socket repeated" && mode == isolateGvx ||
						static && (sn == "tcp" || strings.HasPrefix(sn, "socket") || strings.Contains(sn, "bind extra")) ||
						en == "deno" && strings.HasPrefix(sn, "socket")
					if mode == isolateGvx {
						stubRungvx(t)
					}
					fs := maps.Clone(files)
					fs[".env"] += s.env + "SECRET=s3cr3t-value\n"
					dir := appDir(t, fs)
					useTCP(t)
					setStaticRoot(t)
					a, err := plan(context.Background(), dir, "", true, nil, false)
					if (err != nil) != wantErr {
						t.Fatalf("err = %v, want error: %v", err, wantErr)
					}
					if err != nil {
						return
					}
					x := a.Executable
					// gvx serves tenant code only; static apps run as under landrun.
					guest := mode == isolateGvx && !static
					var rungvx string
					if guest {
						// landrun runs rungvx itself, absolute: no supervisor
						// between reverse-bin's signals and rungvx.
						inner := x[slices.Index(x, "--")+1:]
						if rungvx = inner[0]; filepath.Base(rungvx) != "rungvx" || !filepath.IsAbs(rungvx) {
							t.Fatalf("landrun does not run an absolute rungvx: %q", x)
						}
						// rungvx maps executables from its cache: never on
						// the sockets' root (/run is noexec).
						if c := x[slices.Index(x, "-cache-dir")+1]; strings.HasPrefix(c, staticRoot) {
							t.Errorf("rungvx cache %s under %s", c, staticRoot)
						}
					}
					if mode == isolateUnshare {
						dash := slices.Index(x, "--")
						// Own PID, IPC and UTS namespaces and /proc; killed with its parent.
						ns := []string{"--map-current-user", "--pid", "--fork", "--mount-proc", "--ipc", "--uts", "--kill-child"}
						if filepath.Base(x[0]) != "unshare" || !filepath.IsAbs(x[0]) || !slices.Equal(x[1:dash], ns) {
							t.Fatalf("not absolute unshare %q --: %q", ns, x)
						}
						x = x[dash+1:]
					}
					// landrun, absolute, runs the app's command; under unshare
					// through the sh PID 1, under gvx in rungvx, else directly.
					inner := x[slices.Index(x, "--")+1:]
					sh := []string{"/bin/sh", "-c", `"$@"; exit $?`, "sh"}
					if hasSh := len(inner) >= 4 && slices.Equal(inner[:4], sh); filepath.Base(x[0]) != "landrun" || !filepath.IsAbs(x[0]) || hasSh != (mode == isolateUnshare) ||
						guest != (len(inner) > 1 && inner[0] == rungvx && inner[1] == "run") {
						t.Fatalf("not absolute landrun -- (sh PID 1 iff unshare, rungvx run iff gvx) command: %q", a.Executable)
					}
					if strings.Contains(strings.Join(a.Executable, " "), "s3cr3t-value") {
						t.Errorf("an env value is in argv, which every host user can read: %q", a.Executable)
					}
					if slices.Contains(x, "--best-effort") {
						t.Error("landrun may silently weaken the sandbox: --best-effort")
					}
					if static && slices.Contains(x, "--unrestricted-network") {
						t.Error("static app has network access")
					}
					if path, ok := strings.CutPrefix(a.ReverseProxyTo, "unix/"); ok {
						in := func(root string) bool { r, err := filepath.Rel(root, path); return err == nil && filepath.IsLocal(r) }
						if !in(dir) && !in(staticRoot) {
							t.Errorf("socket %s outside the app dir and static root", path)
						}
					} else if host, _, err := net.SplitHostPort(a.ReverseProxyTo); err != nil || !net.ParseIP(host).IsLoopback() {
						t.Errorf("dials %q, want loopback", a.ReverseProxyTo)
					}
					var binds []string
					for i, arg := range x {
						if arg == "--bind-tcp" {
							binds = append(binds, x[i+1])
						}
					}
					var want []string
					if !static {
						want = []string{"0"}
						if _, port, err := net.SplitHostPort(a.ReverseProxyTo); err == nil {
							want = append(want, port)
						}
						if v := appEnv(a)["REVERSE_BIN_BIND_TCP"]; v != "" && !guest { // the guest's ports are its own
							want = append(want, slices.DeleteFunc(strings.Split(v, ","), func(p string) bool { return p == "0" })...)
						}
					}
					if !slices.Equal(binds, want) {
						t.Errorf("binds %q, want %q", binds, want)
					}
					if slices.Contains(x, "--restrict-bind-tcp") {
						t.Error("--restrict-bind-tcp: every network app has a --bind-tcp, and a static app no network")
					}
					if sn == "health" && (a.HealthMethod != "GET" || a.HealthPath != "/h" || a.HealthStatus != 2) {
						t.Errorf("health = %s %s %d, want GET /h 2", a.HealthMethod, a.HealthPath, a.HealthStatus)
					}
				})
			}
		}
	}
}

// FuzzParseDotEnv feeds app-controlled .env bytes to the parser: it must not
// panic, and every key it returns is non-empty and trimmed, with no "=" and
// no key or value holding "\n", so one line cannot become a second KEY=value
// in the app's env. A "\r" may stay in a key: it cannot split an entry.
func FuzzParseDotEnv(f *testing.F) {
	for _, s := range []string{"A=1\n", "export B='x y'\n# c\n", "=v\nk\n", " K = \"v\" \r\n", "A=1\nA=2\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		env, err := parseDotEnv(b)
		if err != nil {
			return
		}
		for k, v := range env {
			if k == "" || k != strings.TrimSpace(k) || strings.ContainsAny(k, "=\n") || strings.Contains(v, "\n") {
				t.Fatalf("parsed %q to key %q value %q", b, k, v)
			}
		}
	})
}

// TestPlanRefusesOldKernel: plan, and so --as-app, refuses a sandboxed app
// on a kernel below MinLandlockABI instead of running a weaker sandbox.
func TestPlanRefusesOldKernel(t *testing.T) {
	old := landlockABI
	landlockABI = func() int { return MinLandlockABI - 1 }
	t.Cleanup(func() { landlockABI = old })
	dir := appDir(t, map[string]string{".env": "REVERSE_BIN_COMMAND=./srv\n"})
	for _, command := range [][]string{nil, {"sh"}} {
		if _, err := plan(context.Background(), dir, "", true, command, false); err == nil || !strings.Contains(err.Error(), "Landlock ABI") {
			t.Errorf("command %q: err = %v, want Landlock ABI refusal", command, err)
		}
	}
}

// TestStaticAppsGetOwnSocketDir: each static app serves in a socket dir of
// its own under staticRoot, and only that dir is writable to it.
func TestStaticAppsGetOwnSocketDir(t *testing.T) {
	requireLandlock(t)
	setStaticRoot(t)
	var dirs []string
	for range 2 {
		a, err := plan(context.Background(), appDir(t, map[string]string{"index.html": "ok\n"}), "", true, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		sockDir := filepath.Dir(strings.TrimPrefix(a.ReverseProxyTo, "unix/"))
		if filepath.Dir(sockDir) != staticRoot {
			t.Fatalf("socket dir %s not directly under %s", sockDir, staticRoot)
		}
		if st, err := os.Stat(sockDir); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("socket dir %s not private (0700): %v %v", sockDir, st.Mode(), err)
		}
		var rw []string
		for i, arg := range a.Executable {
			if arg == "--rw" {
				rw = append(rw, a.Executable[i+1])
			}
		}
		if !slices.Equal(rw, []string{"/dev", sockDir}) {
			t.Fatalf("writable = %q, want /dev and %s", rw, sockDir)
		}
		dirs = append(dirs, sockDir)
	}
	if dirs[0] == dirs[1] {
		t.Fatalf("two static apps share socket dir %s", dirs[0])
	}
}

// TestPlanRefusesSymlinksOutOfApp: the files that pick the app kind and the
// SOCKET_PATH directory are resolved inside the app dir, so a symlink to
// another app's files is an error, not a static site or a socket there.
func TestPlanRefusesSymlinksOutOfApp(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "index.html"), "other app\n", 0o644)
	for name, link := range map[string]string{
		"index.html": filepath.Join(outside, "index.html"),
		"main.ts":    filepath.Join(outside, "index.html"),
		"sock":       outside, // with SOCKET_PATH=sock/s.sock
		"control":    "",      // no symlink: a plain index.html plans
	} {
		files := map[string]string{}
		if name == "sock" {
			files[".env"] = "REVERSE_BIN_COMMAND=./srv\nSOCKET_PATH=sock/s.sock\n"
		}
		if link == "" {
			files["index.html"] = "ok\n"
		}
		dir := appDir(t, files)
		if link != "" {
			if err := os.Symlink(link, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		_, err := planOf(t, dir)
		if link == "" && err != nil || link != "" && (err == nil || !strings.Contains(err.Error(), "escapes from parent")) {
			t.Errorf("%s: err = %v, want os.Root escape refusal: %v", name, err, link != "")
		}
	}
}

// TestStaticConfig pins the static server's config, Caddy's file-server
// command plus one route: paths with a dot segment (.env, .git/, sops files
// under a dot dir) answer 404, except /.well-known/. TestKindsServeHTTP
// proves it against the real Caddy.
func TestStaticConfig(t *testing.T) {
	for root, files := range map[string]map[string]string{".": {"index.html": ""}, "dist": {"dist/index.html": ""}} {
		a, err := planOf(t, appDir(t, files))
		if err != nil {
			t.Fatal(err)
		}
		// json.Marshal sorts keys; durations are nanoseconds, as Caddy reads them.
		want := `{"admin":{"config":{"persist":false},"disabled":true},"apps":{"http":{"servers":{"static":{` +
			`"idle_timeout":30000000000,"listen":["unix/` + a.ReverseProxyTo[5:] + `"],"max_header_bytes":10240,"read_header_timeout":10000000000,"routes":[` +
			`{"handle":[{"handler":"static_response","status_code":404}],"match":[{"not":[{"path":["/.well-known/*"]}],"path_regexp":{"pattern":"(^|/)\\."}}],"terminal":true},` +
			`{"handle":[{"encodings":{"gzip":{},"zstd":{}},"handler":"encode","prefer":["zstd","gzip"]},{"handler":"file_server","root":"` + root + `"}]}]}}}}}`
		if got := a.Executable[4]; got != want {
			t.Errorf("root %s config:\n%s\nwant\n%s", root, got, want)
		}
	}
}

// TestUprootServesTCPAppsOnSocketDir: by default, an app with no TCP config
// runs under resocket-uproot -p '*:DIR/', DIR private to the app and the
// only extra write grant, Caddy proxying to unix/DIR/, and no TCP port granted
// beyond kernel-picked ones. An explicit port keeps plain TCP.
func TestUprootServesTCPAppsOnSocketDir(t *testing.T) {
	requireLandlock(t)
	setSocketRoot(t)
	// plan resolves the command on the app's PATH: a stub where no deno is installed (CI).
	if _, err := exec.LookPath("deno"); err != nil {
		bin := t.TempDir()
		writeFile(t, filepath.Join(bin, "deno"), "#!/bin/sh\nexit 1\n", 0o755)
		t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	}

	app := appDir(t, map[string]string{"main.ts": ""})
	a, err := plan(context.Background(), app, "", true, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSuffix(strings.TrimPrefix(a.ReverseProxyTo, "unix/"), "/")
	if a.ReverseProxyTo != "unix/"+dir+"/" || filepath.Dir(dir) != socketRoot {
		t.Fatalf("upstream = %q, want unix/<dir under %s>/", a.ReverseProxyTo, socketRoot)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("socket dir %s not private (0700): %v", dir, err)
	}
	// The command reaches uproot resolved on the app's PATH, with no shell in between.
	deno, err := exec.LookPath("deno")
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(a.Executable, " ")
	wantCmd := "/usr/lib/reverse-bin/resocket-uproot -r / --keep-env -e PATH=" + os.Getenv("PATH") + " -e HOME=" + app + "/data -e TMPDIR=data -w " + app + " -p *:" + dir + "/ -- " + deno + " serve --watch --allow-all --host 127.0.0.1 --port 8000 main.ts"
	if !strings.Contains(argv, wantCmd) {
		t.Fatalf("command %q lacks %q", argv, wantCmd)
	}
	var rw, bind []string
	for i, arg := range a.Executable {
		switch arg {
		case "--rw":
			rw = append(rw, a.Executable[i+1])
		case "--bind-tcp":
			bind = append(bind, a.Executable[i+1])
		}
	}
	if !slices.Equal(rw, []string{"/dev", dir}) || !slices.Equal(bind, []string{"0"}) {
		t.Fatalf("writable = %q (want /dev %s), bind-tcp = %q (want 0)", rw, dir, bind)
	}
	if env := appEnv(a); env["UPROOT_TMP_DIR"] != dir+"/tmp" {
		t.Fatalf("UPROOT_TMP_DIR = %q, want %s/tmp", env["UPROOT_TMP_DIR"], dir)
	}

	tcp, err := plan(context.Background(), appDir(t, map[string]string{"main.ts": "", ".env": "REVERSE_BIN_PORT=9123\n"}), "", true, nil, false)
	if err != nil || tcp.ReverseProxyTo != "127.0.0.1:9123" || strings.Contains(strings.Join(tcp.Executable, " "), uprootPath) {
		t.Fatalf("explicit port: upstream %q, uproot in command: %v (err %v)", tcp.ReverseProxyTo, strings.Contains(strings.Join(tcp.Executable, " "), uprootPath), err)
	}
}

// TestGvxSkipsUproot: under gvx rungvx publishes the guest's port, and the
// guest could not create uproot's sockets in a host dir; rungvx accepts
// before the app listens, so readiness is an HTTP answer unless set.
func TestGvxSkipsUproot(t *testing.T) {
	requireLandlock(t)
	stubRungvx(t)
	setIsolation(t, isolateGvx)
	setSocketRoot(t)
	setStaticRoot(t)
	for env, health := range map[string]string{"": "/", "REVERSE_BIN_HEALTH_PATH=\n": "", "REVERSE_BIN_HEALTH_PATH=/h\n": "/h"} {
		a, err := plan(context.Background(), appDir(t, map[string]string{"main.ts": "", ".env": env}), "", true, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if argv := strings.Join(a.Executable, " "); strings.Contains(argv, uprootPath) || !strings.HasSuffix(a.ReverseProxyTo, "/app.sock") {
			t.Errorf("%q: uproot or not app.sock under gvx: %s -> %s", env, argv, a.ReverseProxyTo)
		}
		if a.HealthPath != health {
			t.Errorf("%q: health path %q, want %q", env, a.HealthPath, health)
		}
	}
}
