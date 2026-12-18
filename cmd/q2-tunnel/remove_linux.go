//go:build linux

package main

import "syscall"

// startRemoveWatch starts the watch in a session of its own, so the launcher's KILL, 2 s after its
// TERM, leaves it running: a minute, every second.
func startRemoveWatch(dir, keys string, logf func(string, ...any)) {
	cmd := watchRemove(dir, keys, "/proc/mounts", 60, "1")
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		logf("remove watch: %v", err)
		return
	}
	cmd.Process.Release()
}
