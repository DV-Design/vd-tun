//go:build !windows && !darwin

package main

import "errors"

// Linux: whole-computer mode needs root (sudo); the window does not offer it.
const canElevate = false

const elevatedFlag = "--restarted-as-admin"

func elevate() (restart bool, err error) { return false, errors.New("not supported") }

func runHelper(args []string) {}

func setHelper(x interface{}) {}
