//go:build !windows && !darwin

package main

import "os/exec"

func openWindow(u string) { exec.Command("xdg-open", u).Start() }
