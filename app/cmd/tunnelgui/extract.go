package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// extractCores writes the built-in sing-box and Xray to <dir>/cores/<hash>/ (once per version) and returns their
// paths. Files already there are checked against the built-in bytes; anything else in cores/ is removed.
// On Windows the files are then held open without write sharing, so nothing can swap them while we run
// (that matters in TUN mode, which runs as administrator from a folder the user can write).
func extractCores(fsys fs.FS, dir string) (map[string]string, error) {
	h := sha256.New()
	files := map[string][]byte{}
	for _, name := range []string{"sing-box", "xray"} {
		b, err := fs.ReadFile(fsys, path.Join("embedded", exeName(name)))
		if err != nil {
			return nil, fmt.Errorf("built-in %s: %w", name, err)
		}
		files[name] = b
		h.Write(b)
	}
	ver := hex.EncodeToString(h.Sum(nil))[:16]
	base := filepath.Join(dir, "cores")
	out := filepath.Join(base, ver)
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, err
	}
	paths := map[string]string{}
	for name, b := range files {
		p := filepath.Join(out, exeName(name))
		if !sameFile(p, b) {
			tmp := p + ".tmp"
			if err := os.WriteFile(tmp, b, 0o700); err != nil {
				return nil, err
			}
			if err := os.Rename(tmp, p); err != nil {
				os.Remove(tmp)
				return nil, err
			}
		}
		if err := holdFile(p, b); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		paths[name] = p
	}
	// older versions
	if ents, err := os.ReadDir(base); err == nil {
		for _, e := range ents {
			if e.Name() != ver && !strings.HasPrefix(e.Name(), ".") {
				os.RemoveAll(filepath.Join(base, e.Name()))
			}
		}
	}
	return paths, nil
}

func sameFile(p string, want []byte) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	return sameContent(f, want)
}

func sameContent(r io.Reader, want []byte) bool {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil || n != int64(len(want)) {
		return false
	}
	w := sha256.Sum256(want)
	return hex.EncodeToString(h.Sum(nil)) == hex.EncodeToString(w[:])
}
