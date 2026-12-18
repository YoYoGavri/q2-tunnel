//go:build !linux

package main

// startRemoveWatch does nothing off the Q2: there is no App Store to remove the app.
func startRemoveWatch(dir, keys string, logf func(string, ...any)) {}
