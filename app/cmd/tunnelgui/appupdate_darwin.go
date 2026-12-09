package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"tunnelapp/internal/i18n"
	"tunnelapp/internal/sysbin"
	"tunnelapp/internal/update"
)

const updatePackage = update.Mac

// appBundle: the .app this copy runs from.
func appBundle() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	b := filepath.Dir(filepath.Dir(filepath.Dir(exe))) // VD-TUN.app/Contents/MacOS/VD-TUN
	if !strings.HasSuffix(b, ".app") || strings.Contains(b, "/AppTranslocation/") {
		return "", errors.New(i18n.T("upd_move_app"))
	}
	return b, nil
}

// installUpdate: unpack the zip, swap the .app (the old one is kept in the update folder until the next start)
// and open the new one.
func installUpdate(zip string) error {
	b, err := appBundle()
	if err != nil {
		return err
	}
	d := filepath.Dir(zip)
	x := filepath.Join(d, "new")
	if out, err := sysbin.Command("ditto", "-x", "-k", zip, x).CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(out)) + " " + err.Error())
	}
	n := filepath.Join(x, "VD-TUN.app")
	if st, err := os.Stat(filepath.Join(n, "Contents", "MacOS", "VD-TUN")); err != nil || st.IsDir() {
		return errors.New("update: no VD-TUN.app in the package")
	}
	old := filepath.Join(d, "old.app")
	os.RemoveAll(old)
	if err := os.Rename(b, old); err != nil {
		return errors.New(i18n.T("upd_move_app"))
	}
	if err := os.Rename(n, b); err != nil {
		os.Rename(old, b)
		return err
	}
	args := []string{"-n"}
	for _, kv := range os.Environ() { // VDTUN_STATE_DIR and the like (tests): open(1) does not pass the environment
		if strings.HasPrefix(kv, "VDTUN_") {
			args = append(args, "--env", kv)
		}
	}
	if err := exec.Command("/usr/bin/open", append(args, b, "--args", updatedFlag)...).Run(); err != nil {
		os.RemoveAll(b)
		os.Rename(old, b)
		return err
	}
	return nil
}

func cleanupUpdate() { os.RemoveAll(filepath.Join(dir, "update")) }
