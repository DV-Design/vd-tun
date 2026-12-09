package main

import (
	"log"
	"os"

	"golang.org/x/sys/windows/registry"
)

// registerLinks makes vdtun:// links (the "Add subscription" button on the user's page) open this program,
// for the current user only (no administrator rights). Done at every start: the program may have been moved.
func registerLinks() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	set := func(path, name, value string) error {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+path, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		return k.SetStringValue(name, value)
	}
	for _, e := range []error{
		set("vdtun", "", "URL:VD-TUN"),
		set("vdtun", "URL Protocol", ""),
		set(`vdtun\DefaultIcon`, "", `"`+exe+`",0`),
		set(`vdtun\shell\open\command`, "", `"`+exe+`" "%1"`),
	} {
		if e != nil {
			log.Printf("vdtun:// links: %v", e)
			return
		}
	}
}
