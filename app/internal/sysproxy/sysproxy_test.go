package sysproxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBypassHasRussianAndLocal(t *testing.T) {
	need := map[string]bool{"*.ru": false, "*.xn--p1ai": false, "*.su": false, "localhost": false, "127.0.0.1": false}
	for _, b := range Bypass {
		if _, ok := need[b]; ok {
			need[b] = true
		}
	}
	for k, ok := range need {
		if !ok {
			t.Errorf("bypass list lacks %s", k)
		}
	}
}

func TestSaveKeepsTheOldestState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "prev.json")
	if err := save(p, map[string]string{"k": "users own"}); err != nil {
		t.Fatal(err)
	}
	save(p, map[string]string{"k": "ours"}) // a second Set must not overwrite the user's settings
	d, ok := load(p)
	if !ok || d["k"] != "users own" {
		t.Fatalf("saved state %v", d)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("saved state mode %v", st.Mode())
	}
}

func TestRestoreWithoutSavedIsNoop(t *testing.T) {
	if err := Restore(filepath.Join(t.TempDir(), "none.json")); err != nil {
		t.Fatal(err)
	}
}
