package main

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSOPSPolicy(t *testing.T) {
	p := SOPSPolicy("/opt/sops", "/keys/age.txt")
	assertContains(t, p.readOnlyExec, "/opt/sops")
	assertContains(t, p.readOnly, "/keys/age.txt")
	if p.unrestrictedNetwork || len(p.readWrite) > 0 || len(p.readWriteExec) > 0 {
		t.Fatalf("SOPSPolicy grants network or writes: %#v", p)
	}
	if len(p.unix) > 0 {
		t.Fatalf("SOPSPolicy unix = %#v, want no socket", p.unix)
	}
	if got := SOPSPolicy("/opt/sops", ""); len(got.readOnly) != 1 {
		t.Fatalf("readOnly without key = %#v, want only /etc", got.readOnly)
	}
}

func TestRuntimePolicyRejectsSymlinkedData(t *testing.T) {
	appDir := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(appDir, "data")); err != nil {
		t.Fatal(err)
	}
	if _, err := RuntimePolicy(appDir, false, ""); err == nil {
		t.Fatal("symlinked data accepted")
	}
}

func TestRuntimePolicy(t *testing.T) {
	appDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(appDir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := mustRuntimePolicy(t, appDir, false, "/run/sock", "/etc")
	for _, want := range []string{"/bin", "/usr", "/lib", "/proc", "/sys/fs/cgroup", appDir} {
		assertContains(t, p.readOnlyExec, want)
	}
	// Invariant: /lib64 is granted exactly when this host has it.
	if _, err := os.Stat("/lib64"); err == nil {
		assertContains(t, p.readOnlyExec, "/lib64")
	} else {
		assertNotContains(t, p.readOnlyExec, "/lib64")
	}
	for _, want := range []string{"/etc", "/sys"} {
		assertContains(t, p.readOnly, want)
	}
	for _, want := range []string{"/dev", "/run/sock"} {
		assertContains(t, p.readWrite, want)
	}
	assertContains(t, p.readWriteExec, filepath.Join(appDir, "data"))
	assertNotContains(t, p.readWrite, filepath.Join(appDir, "data"))
	if !p.unrestrictedNetwork {
		t.Fatal("unrestrictedNetwork = false, want true")
	}

	static := mustRuntimePolicy(t, appDir, true, "/run/sock", "/etc")
	assertNotContains(t, static.readOnly, "/sys")
	assertNotContains(t, static.readWrite, filepath.Join(appDir, "data"))
	assertNotContains(t, static.readWriteExec, filepath.Join(appDir, "data"))
	if static.unrestrictedNetwork {
		t.Fatal("static unrestrictedNetwork = true, want false")
	}
	if len(static.unix) > 0 {
		t.Fatalf("static unix = %#v, want no socket", static.unix)
	}
}

func TestEtcSymlinkGrants(t *testing.T) {
	appDir := t.TempDir()
	targetDir := t.TempDir()
	target := filepath.Join(targetDir, "stub-resolv.conf")
	writeSandboxTestFile(t, target, "nameserver 127.0.0.53\n")
	// Explicit /tmp so the parent is exactly a broadDirs entry regardless of $TMPDIR.
	tmpFile, err := os.CreateTemp("/tmp", "sandbox-broad-*")
	if err != nil {
		t.Fatal(err)
	}
	tmpFile.Close()
	t.Cleanup(func() { os.Remove(tmpFile.Name()) })

	tests := []struct {
		name   string
		appDir string // defaults to appDir
		link   string // symlink target; "" means regular file
		static bool
		want   []string
	}{
		{name: "sibling of app dir adds parent", link: target, want: []string{targetDir}},
		{name: "regular file adds nothing"},
		{name: "symlink into /usr adds nothing", link: "/usr/share/zoneinfo/UTC"},
		{name: "broken symlink adds nothing", link: filepath.Join(targetDir, "missing")},
		// appDir must not be under /tmp, or the app-dir guard would refuse it first.
		{name: "broad parent refused", appDir: "/apps/demo", link: tmpFile.Name()},
		{name: "app dir ancestor refused", appDir: filepath.Join(targetDir, "app"), link: target},
		{name: "static app adds nothing", link: target, static: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := tt.appDir
			if app == "" {
				app = appDir
			}
			etcDir := t.TempDir()
			resolv := filepath.Join(etcDir, "resolv.conf")
			if tt.link == "" {
				writeSandboxTestFile(t, resolv, "nameserver 127.0.0.53\n")
			} else if err := os.Symlink(tt.link, resolv); err != nil {
				t.Fatal(err)
			}
			p := mustRuntimePolicy(t, app, tt.static, "", etcDir)
			if got := extraGrants(p.readOnly, "/etc", "/sys"); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("runtime extra read-only grants = %#v, want %#v", got, tt.want)
			}
			// Unix connects: the app's own sockets and the resolver's, nothing else.
			if wantUnix := append([]string{app}, tt.want...); !tt.static && !reflect.DeepEqual(p.unix, wantUnix) {
				t.Fatalf("unix grants = %#v, want %#v", p.unix, wantUnix)
			}
		})
	}
}

func TestWithWritable(t *testing.T) {
	appDir := t.TempDir()
	base := mustRuntimePolicy(t, appDir, false, "", "/etc")
	p := base.WithWritable(appDir)
	assertNotContains(t, p.readOnlyExec, appDir)
	if !reflect.DeepEqual(p.readWriteExec, []string{appDir}) {
		t.Fatalf("readWriteExec = %#v, want [%q]", p.readWriteExec, appDir)
	}
	if !reflect.DeepEqual(p.readOnly, base.readOnly) || !reflect.DeepEqual(p.readWrite, base.readWrite) || p.unrestrictedNetwork != base.unrestrictedNetwork {
		t.Fatalf("WithWritable changed other grants: %#v, base %#v", p, base)
	}
	if !reflect.DeepEqual(extraGrants(base.readOnlyExec, p.readOnlyExec...), []string{appDir}) {
		t.Fatalf("readOnlyExec = %#v, want base %#v without %q", p.readOnlyExec, base.readOnlyExec, appDir)
	}
	assertContains(t, base.readOnlyExec, appDir)
}

// TestRequireABI: the sandbox runs only from Landlock ABI 11 (Linux 7.3),
// where landrun enforces unix, UDP and whiteout restrictions instead of
// warning that it cannot.
func TestRequireABI(t *testing.T) {
	for abi, ok := range map[int]bool{0: false, 6: false, 10: false, 11: true, 12: true} {
		if err := requireABI(abi); (err == nil) != ok {
			t.Errorf("requireABI(%d) = %v, want accepted %v", abi, err, ok)
		}
	}
}

// TestCommand: strict landrun (no --best-effort), env by name, the command
// after --; the unix grants always reach landrun, as every accepted kernel
// enforces them.
func TestCommand(t *testing.T) {
	p := Policy{readOnly: []string{"/etc"}, unix: []string{"/apps/demo", "/run/systemd/resolve"}}
	got := Command(p, []string{"A", "B"}, []string{"app", "--rw", "/"})
	want := []string{"landrun", "--ro", "/etc", "--unix", "/apps/demo", "--unix", "/run/systemd/resolve",
		"--env", "A", "--env", "B", "--", "app", "--rw", "/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Command = %#v, want %#v", got, want)
	}
}

func TestLandrunArgs(t *testing.T) {
	p := Policy{
		readOnlyExec:        []string{"/bin", "/usr"},
		readWriteExec:       []string{"/apps/demo"},
		readOnly:            []string{"/etc", "/run/systemd/resolve"},
		readWrite:           []string{"/dev"},
		unix:                []string{"/apps/demo"},
		unrestrictedNetwork: true,
		bindTCP:             []string{"0", "9001", "9229"},
	}
	want := []string{"--rox", "/bin", "--rox", "/usr", "--rwx", "/apps/demo", "--ro", "/etc", "--ro", "/run/systemd/resolve", "--rw", "/dev",
		"--unix", "/apps/demo", "--unrestricted-network", "--bind-tcp", "0", "--bind-tcp", "9001", "--bind-tcp", "9229"}
	if got := landrunArgs(p); !reflect.DeepEqual(got, want) {
		t.Fatalf("landrunArgs = %#v, want %#v", got, want)
	}
	p.unrestrictedNetwork, p.bindTCP = false, nil
	assertNotContains(t, landrunArgs(p), "--unrestricted-network")
	assertNotContains(t, landrunArgs(p), "--bind-tcp")
}

// extraGrants returns values not in the baseline, preserving order.
func extraGrants(values []string, baseline ...string) []string {
	var extra []string
	for _, value := range values {
		if !slices.Contains(baseline, value) {
			extra = append(extra, value)
		}
	}
	return extra
}

func assertContains(t *testing.T, values []string, want string) {
	t.Helper()
	if slices.Contains(values, want) {
		return
	}
	t.Fatalf("%q not in %#v", want, values)
}

func writeSandboxTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertNotContains(t *testing.T, values []string, unwanted string) {
	t.Helper()
	for _, value := range values {
		if value == unwanted {
			t.Fatalf("%q unexpectedly in %#v", unwanted, values)
		}
	}
}

func mustRuntimePolicy(t *testing.T, appDir string, static bool, socketDir, etcDir string) Policy {
	t.Helper()
	p, err := runtimePolicy(appDir, static, socketDir, etcDir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLandrunRuntimePolicySurvivesResolvConfReplacement runs the rendered
// runtime policy through landrun and checks that the resolv.conf target stays
// readable after an atomic replace, as systemd-resolved performs.
func TestLandrunRuntimePolicySurvivesResolvConfReplacement(t *testing.T) {
	requireLandrun(t)

	appDir := t.TempDir()
	resolveDir := t.TempDir()
	target := filepath.Join(resolveDir, "stub-resolv.conf")
	writeSandboxTestFile(t, target, "nameserver 10.0.0.1\n")
	etcDir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(etcDir, "resolv.conf")); err != nil {
		t.Fatal(err)
	}
	flag := filepath.Join(t.TempDir(), "replaced")

	p := mustRuntimePolicy(t, appDir, false, "", etcDir)
	assertContains(t, p.readOnly, resolveDir)

	script := "cat " + target + " && while [ ! -e " + flag + " ]; do sleep 0.05; done && cat " + target
	argv := Command(p, nil, []string{"/bin/sh", "-c", script})
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	done := make(chan struct{})
	var out []byte
	var runErr error
	var stderr bytes.Buffer
	cmd.Stderr = &stderr // landrun warns there about what this kernel cannot enforce
	go func() {
		defer close(done)
		out, runErr = cmd.Output()
	}()

	time.Sleep(300 * time.Millisecond)
	tmp := filepath.Join(resolveDir, ".stub-resolv.conf.tmp")
	writeSandboxTestFile(t, tmp, "nameserver 10.0.0.2\n")
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}
	writeSandboxTestFile(t, flag, "")

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("landrun did not finish; output:\n%s", out)
	}
	if runErr != nil {
		t.Fatalf("landrun failed: %v\n%s", runErr, out)
	}
	want := "nameserver 10.0.0.1\nnameserver 10.0.0.2\n"
	if got := string(out); got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
	if strings.Contains(string(out), "denied") {
		t.Fatalf("output contains denial: %q", out)
	}
}

// TestLandrunCommand checks Command against the real landrun: app flags after
// -- reach the app, env values arrive by name, and the sandbox is enforced.
func TestLandrunCommand(t *testing.T) {
	requireLandrun(t)
	outside := filepath.Join(t.TempDir(), "escape")
	p := Policy{readOnlyExec: hostDirs("/bin", "/usr", "/lib", "/lib64")}
	script := `printf '%s %s' "$1" "$SECRET"; touch "$2" || true`
	argv := Command(p, []string{"SECRET"}, []string{"/bin/sh", "-c", script, "sh", "--rw", outside})
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SECRET=s3cret"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("landrun failed: %v\n%s", err, out)
	}
	if got := string(out); got != "--rw s3cret" {
		t.Fatalf("output = %q, want %q", got, "--rw s3cret")
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("sandboxed command wrote outside its grants")
	}
}

// TestLandrunRuntimePolicyAllowsWriteThenExecInData pins the contract that an
// app can install and run a binary in data/ while its source stays read-only.
// TestRuntimePolicy pins the explicit --rwx flag itself.
func TestLandrunRuntimePolicyAllowsWriteThenExecInData(t *testing.T) {
	requireLandrun(t)
	appDir := t.TempDir()
	data := filepath.Join(appDir, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	p := mustRuntimePolicy(t, appDir, false, "", "/etc")

	bin := filepath.Join(data, "tool")
	script := "printf '#!/bin/sh\\necho ran\\n' > " + bin + " && chmod +x " + bin + " && " + bin +
		" && ! touch " + filepath.Join(appDir, "src") + " 2>/dev/null && echo src-ro"
	argv := Command(p, nil, []string{"/bin/sh", "-c", script})
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr // landrun warns there about what this kernel cannot enforce
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("landrun failed: %v\n%s", err, stderr.Bytes())
	}
	if got, want := string(out), "ran\nsrc-ro\n"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

// unixConnectHelper makes the test binary a unix socket client: run with
// UNIX_CONNECT=path it exits 0 if connect(2) to path succeeds, 3 if not.
func init() {
	path := os.Getenv("UNIX_CONNECT")
	if path == "" {
		return
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		os.Exit(3)
	}
	c.Close()
	os.Exit(0)
}

// TestLandrunUnixConnectsStayInAppDir runs RuntimePolicy under landrun: an app
// reaches a socket under its own data/ but not another same-uid app's, the
// case of a database listening on a pathname socket.
func TestLandrunUnixConnectsStayInAppDir(t *testing.T) {
	requireLandrun(t)
	root := t.TempDir()
	self, other := filepath.Join(root, "self"), filepath.Join(root, "other")
	listen := func(dir string) string {
		if err := os.MkdirAll(filepath.Join(dir, "data", "run"), 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "data", "run", ".s.PGSQL.5432")
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		return path
	}
	own, foreign := listen(self), listen(other)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p, err := RuntimePolicy(self, false, "")
	if err != nil {
		t.Fatal(err)
	}
	p.readOnlyExec = append(p.readOnlyExec, filepath.Dir(exe))
	for path, want := range map[string]int{own: 0, foreign: 3} {
		argv := Command(p, []string{"UNIX_CONNECT"}, []string{exe})
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "UNIX_CONNECT=" + path}
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("connect %s: exit %d, want %d\n%s", path, got, want, out)
		}
	}
}

// TestHostDirs checks missing system dirs are dropped, since landrun refuses
// a missing path and arm64 Debian has no /lib64.
func TestHostDirs(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "lib64")
	if got := hostDirs("/usr", missing); !slices.Equal(got, []string{"/usr"}) {
		t.Fatalf("hostDirs = %q, want [/usr]", got)
	}
}
