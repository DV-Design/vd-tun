//go:build embedcores

package main

import "embed"

// The cores for the target OS, copied here by tools/package.sh: one executable file for the user.
//
//go:embed embedded
var embeddedCores embed.FS

const haveEmbeddedCores = true
