//go:build !embedcores

package main

import "embed"

// Development builds: cores next to the binary or in ./cores (see cores.FindBinary).
var embeddedCores embed.FS

const haveEmbeddedCores = false
