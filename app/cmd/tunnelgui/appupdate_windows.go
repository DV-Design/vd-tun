package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"tunnelapp/internal/sysbin"
	"tunnelapp/internal/update"
)

const updatePackage = update.Windows

// installUpdate: the running exe cannot be overwritten but can be renamed: it moves to .old, the new one takes its
// name and is started; the next start removes the .old.
func installUpdate(newExe string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	old := exe + ".old"
	os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return err
	}
	if err := moveFile(newExe, exe); err != nil {
		os.Rename(old, exe)
		return err
	}
	if err := sysbin.Hide(exec.Command(exe, updatedFlag)).Start(); err != nil {
		os.Remove(exe)
		os.Rename(old, exe)
		return err
	}
	return nil
}

func moveFile(src, dst string) error {
	if os.Rename(src, dst) == nil {
		return nil
	}
	in, err := os.Open(src) // another drive
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}

// cleanupUpdate: the previous copy has quit by now.
func cleanupUpdate() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	for i := 0; i < 10; i++ {
		if os.Remove(exe+".old") == nil || !exists(exe+".old") {
			break
		}
		time.Sleep(3 * time.Second)
	}
	os.RemoveAll(filepath.Join(dir, "update"))
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }
