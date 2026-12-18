//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"unsafe"
)

// kernelLandlockABI returns the kernel's Landlock ABI version, or 0 without
// Landlock.
func kernelLandlockABI() int {
	// landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION); the
	// syscall number is 444 on every architecture.
	abi, _, errno := syscall.Syscall(444, 0, 0, 1)
	if errno != 0 {
		return 0
	}
	return int(abi)
}

// dieWithParent makes the kernel SIGKILL this process, and so the exec'd
// unshare and its sandbox, when sshd's session process exits. Without a PTY,
// sshd sends no hangup when the client disconnects.
//
// The setting belongs to the calling thread and survives exec only when that
// same thread execs, so the goroutine stays locked to it.
func dieWithParent() error {
	runtime.LockOSThread()
	parent := os.Getppid()
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0); errno != 0 {
		return fmt.Errorf("%s: set parent death signal: %w", Name, errno)
	}
	// A parent that exited before prctl never triggers the signal; we would
	// already have been reparented.
	if os.Getppid() != parent {
		return fmt.Errorf("%s: session parent already exited", Name)
	}
	return nil
}

// isTerminal reports whether fd is a terminal.
func isTerminal(fd int) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

// superviseGroup runs argv in a process group of its own, kills the group
// when argv exits, and exits with argv's status: without a PID namespace,
// nothing else ends what the command left running. SIGINT and SIGTERM go to
// stop; SIGHUP SIGKILLs the group. rb-ssh's parent death signal
// (dieWithParent) becomes SIGHUP, so a session that ends without a PTY, by
// sshd's session process exiting, takes the group with it. If the detector
// is SIGKILLed, argv gets SIGKILL; its children, and any that call setsid,
// escape.
func superviseGroup(path string, argv, env []string, stop func(pgid int, sig syscall.Signal)) error {
	hup, sigs := make(chan os.Signal, 1), make(chan os.Signal, 2)
	signal.Notify(hup, syscall.SIGHUP)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	// Death signals belong to threads: argv's to the one that forks it, and
	// dieWithParent's to the one it locked (this goroutine, if it ran).
	runtime.LockOSThread()
	var death int32
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&death)), 0); errno != 0 {
		return fmt.Errorf("%s: get parent death signal: %w", Name, errno)
	}
	if death != 0 {
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_PDEATHSIG, uintptr(syscall.SIGHUP), 0); errno != 0 {
			return fmt.Errorf("%s: set parent death signal: %w", Name, errno)
		}
	}
	cmd := exec.Command(path)
	cmd.Args, cmd.Env = argv, env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return err
	}
	pgid := cmd.Process.Pid
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	for {
		select {
		case <-hup:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		case sig := <-sigs:
			stop(pgid, sig.(syscall.Signal))
		case <-done:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if ws.Signaled() {
				os.Exit(128 + int(ws.Signal()))
			}
			os.Exit(ws.ExitStatus())
		}
	}
}

// killGroup is superviseGroup's stop for a plain command.
func killGroup(pgid int, sig syscall.Signal) { _ = syscall.Kill(-pgid, sig) }
