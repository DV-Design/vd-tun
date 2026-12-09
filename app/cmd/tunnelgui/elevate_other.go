//go:build !windows

package main

import "errors"

// On macOS whole-computer mode needs root (sudo); the window does not offer it.
const canElevate = false

const elevatedFlag = "--restarted-as-admin"

func elevate() error { return errors.New("not supported") }
