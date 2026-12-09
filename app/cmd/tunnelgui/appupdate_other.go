//go:build !windows && !darwin

package main

import "errors"

const updatePackage = "" // Linux: no package to update to

func installUpdate(string) error { return errors.New("not supported") }

func cleanupUpdate() {}
