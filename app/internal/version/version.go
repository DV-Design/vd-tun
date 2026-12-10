// Package version: the app's version, one place for every platform. tools/package.sh and
// tools/publish-downloads.sh read it from here; Android's versionName must match (the publish script checks).
package version

// Version is a var so that a test build can claim an older one (-ldflags -X).
var Version = "0.3.10"
