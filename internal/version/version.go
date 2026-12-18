// Package version reports which build of esum is running.
package version

import "runtime/debug"

// Version is set at build time:
//
//	go build -ldflags "-X github.com/p-jungjitdamrong/es-user-manager/internal/version.Version=v0.1.0"
//
// When unset, a `go install ...@v0.1.0` build still reports its module version.
var Version = ""

func Get() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
