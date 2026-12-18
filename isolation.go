package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Isolation modes, chosen per host by the operator in isolationFile.
const (
	// isolateUnshare: unshare (own user, PID, IPC and UTS namespaces, killed
	// with its parent) runs landrun. Needs unprivileged user namespaces.
	isolateUnshare = "unshare"
	// isolateLandrun: landrun alone. For hosts that disable unprivileged user
	// namespaces. Weaker: apps share SysV IPC, see each other's processes,
	// and a child that calls setsid escapes the group kill.
	isolateLandrun = "landrun"
	// isolateGvx: served apps run in gVisor (rungvx, systrap) inside
	// landrun: own kernel, PID tree, IPC and network stack, no user
	// namespaces. Static apps (no tenant code) and --as-app sessions run as
	// under landrun.
	isolateGvx = "gvx"
)

// readIsolation returns the host's isolation mode: the one word in
// isolationFile, or unshare without the file. Anything else is an error, so a
// typo never silently weakens or changes the sandbox.
func readIsolation() (string, error) {
	data, err := os.ReadFile(isolationFile)
	if errors.Is(err, fs.ErrNotExist) {
		return isolateUnshare, nil
	}
	if err != nil {
		return "", err
	}
	switch mode := strings.TrimSpace(string(data)); mode {
	case isolateUnshare, isolateLandrun, isolateGvx:
		return mode, nil
	default:
		return "", fmt.Errorf("%s: unknown isolation %q; want %s, %s or %s", isolationFile, mode, isolateUnshare, isolateLandrun, isolateGvx)
	}
}

// gvxSuperviseFlag starts a served gvx app: DETECTOR --gvx-supervise RUNGVX
// CTL -- ARGV (superviseGvx).
const gvxSuperviseFlag = "--gvx-supervise"

// gvxGuestSocket is where a SOCKET_PATH app listens in the guest: a tmpfs,
// since gVisor cannot create sockets in a host directory.
const gvxGuestSocket = "/run/reverse-bin/app.sock"

// gvxCommand runs command as PID 1 of a gVisor guest whose root is the
// host's system dirs, read-only, with the app dir read-only and data/
// read-write at the same paths, so the app's env stays valid. The guest
// cannot create sockets or fifos in data/. Env passes by
// name. The guest's own network stack serves publish (unix:HOST:GUEST) on
// socketDir/app.sock; socketDir/ctl.sock controls it (superviseGvx).
func gvxCommand(rungvx, appDir, socketDir string, data bool, names []string, publish string, command []string) ([]string, error) {
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		return nil, err
	}
	// Host symlinks resolve in the guest, so links into dirs it lacks fail.
	ro := ",readonly,symlinks=host,perms=host"
	// Not privileged: no raw sockets, no setuid in the guest. The control
	// socket only stops the guest.
	argv := []string{rungvx, "run", "-cache-dir", filepath.Join(socketDir, "cache"), "--host-ca-certs", "--user=host",
		"--privileged=false", "-control-disable", "exec"}
	for _, d := range append(hostDirs("/usr", "/lib", "/lib64", "/etc/alternatives"), appDir) {
		argv = append(argv, "--mount", "type=bind,src="+d+",dst="+d+ro)
	}
	if data {
		d := filepath.Join(appDir, "data")
		// Host symlinks, as landrun mode leaves them (uv venvs); the
		// guest could plant them there under landrun too.
		argv = append(argv, "--mount", "type=bind,src="+d+",dst="+d+",symlinks=host,perms=host")
	}
	// gvx writes the rest of /etc (passwd, hosts, resolv.conf, CA bundle).
	for _, f := range []string{"/etc/localtime", "/etc/mime.types"} {
		if target, err := filepath.EvalSymlinks(f); err == nil {
			argv = append(argv, "-v", target+":"+f+":ro")
		}
	}
	// The guest's /bin holds the -bin executable, so no host /bin bind.
	argv = append(argv, "-v", sh+":/bin/sh:ro", "--tmpfs", filepath.Dir(gvxGuestSocket),
		"-S", filepath.Join(socketDir, "ctl.sock"), "-p", "unix:"+filepath.Join(socketDir, "app.sock")+":"+publish, "-w", appDir)
	for _, name := range names {
		argv = append(argv, "-e", name)
	}
	return append(append(argv, "-bin", sh, "--", "-c", `exec "$@"`, "sh"), command...), nil
}

// superviseGvx runs argv (landrun running rungvx with control socket ctl)
// under superviseGroup. A signal to rungvx would end the guest without
// passing it on, so INT and TERM go to every guest process through ctl.
func superviseGvx(rungvx, ctl string, argv []string) error {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return superviseGroup(path, argv, os.Environ(), func(pgid int, sig syscall.Signal) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// Before rungvx listens on ctl, the guest has served nothing.
		if exec.CommandContext(ctx, rungvx, "kill", "-S", ctl, "--all", "-s", fmt.Sprint(int(sig))).Run() != nil {
			killGroup(pgid, syscall.SIGKILL)
		}
	})
}
