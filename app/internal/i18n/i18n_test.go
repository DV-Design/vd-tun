package i18n

import (
	"strings"
	"testing"
)

func TestEveryStringInBothLanguages(t *testing.T) {
	for k, m := range strs {
		if strings.TrimSpace(m[EN]) == "" || strings.TrimSpace(m[RU]) == "" {
			t.Errorf("%s: missing a language", k)
		}
		if strings.Count(m[EN], "%") != strings.Count(m[RU], "%") {
			t.Errorf("%s: format arguments differ between languages", k)
		}
	}
}

func TestSetAndT(t *testing.T) {
	if Set(RU) != RU || T("quit") != "Выход" || T("working", 3) != "Работает · путей: 3" {
		t.Fatal("ru")
	}
	if Set(EN) != EN || T("quit") != "Quit" {
		t.Fatal("en")
	}
	if T("no-such-key") != "no-such-key" {
		t.Fatal("unknown key")
	}
	if l := Set(Auto); l != EN && l != RU {
		t.Fatalf("auto gave %q", l)
	}
	if norm("ru-RU") != RU || norm("en_US.UTF-8") != EN || norm("") != EN {
		t.Fatal("norm")
	}
}
