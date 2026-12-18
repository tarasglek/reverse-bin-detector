package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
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

// gvxGuestSocket is where a SOCKET_PATH app listens in the guest: a tmpfs,
// since gVisor cannot create sockets in a host directory.
const gvxGuestSocket = "/run/reverse-bin/app.sock"

// gvxCommand runs command as PID 1 of a gVisor guest whose root is the
// host's system dirs, read-only, with the app dir read-only and data/
// read-write at the same paths, so the app's env stays valid. The guest
// cannot create sockets or fifos in data/. Env passes by
// name. The guest's own network stack serves publish (unix:HOST:GUEST) on
// socketDir/app.sock. rungvx passes the first SIGINT or SIGTERM to the
// guest's PID 1, the app, and waits for it; a second one kills the guest.
func gvxCommand(rungvx, appDir, socketDir, cache string, data bool, names []string, publish string, command []string) ([]string, error) {
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		return nil, err
	}
	// Host symlinks resolve in the guest, so links into dirs it lacks fail.
	ro := ",readonly,symlinks=host,perms=host"
	// Not privileged: no raw sockets, no setuid in the guest.
	argv := []string{rungvx, "run", "-cache-dir", cache, "--host-ca-certs", "--user=host", "--privileged=false"}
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
	for _, f := range []string{"/etc/localtime", "/etc/timezone", "/etc/mime.types"} {
		if target, err := filepath.EvalSymlinks(f); err == nil {
			argv = append(argv, "-v", target+":"+f+":ro")
		}
	}
	// The guest's /bin holds the -bin executable, so no host /bin bind.
	argv = append(argv, "-v", sh+":/bin/sh:ro", "--tmpfs", filepath.Dir(gvxGuestSocket),
		"-p", "unix:"+filepath.Join(socketDir, "app.sock")+":"+publish, "-w", appDir)
	for _, name := range names {
		argv = append(argv, "-e", name)
	}
	return append(append(argv, "-bin", sh, "--", "-c", `exec "$@"`, "sh"), command...), nil
}
