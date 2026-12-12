//go:build !linux

package main

func kernelLandlockABI() int { return 0 }

func dieWithParent() error { return nil }
