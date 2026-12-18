package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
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
	case isolateUnshare, isolateLandrun:
		return mode, nil
	default:
		return "", fmt.Errorf("%s: unknown isolation %q; want %s or %s", isolationFile, mode, isolateUnshare, isolateLandrun)
	}
}
