//go:build !windows && !darwin

package main

// registerLinks: on macOS vdtun:// needs an Apple Event handler; the window takes a pasted link instead.
func registerLinks() {}
