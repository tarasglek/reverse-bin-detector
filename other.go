//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func kernelLandlockABI() int { return 0 }

func dieWithParent() error { return nil }

func isTerminal(int) bool { return false }

func superviseGroup(path string, argv, env []string, stop func(pgid int, sig syscall.Signal)) error {
	return errors.New("landrun and gvx isolation need Linux")
}

func killGroup(int, syscall.Signal) {}
