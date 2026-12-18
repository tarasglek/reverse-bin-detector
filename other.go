//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func kernelLandlockABI() int { return 0 }

func dieWithParent() error { return nil }

func isTerminal(int) bool { return false }

func superviseGroup(path string, argv, env []string) error {
	return errors.New("landrun and gvx isolation need Linux")
}
