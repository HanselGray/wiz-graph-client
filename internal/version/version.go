// SPDX-License-Identifier: Apache-2.0

// Package version carries the build identity.  Version is set at link time:
//
//	-ldflags "-X github.com/HanselGray/wiz-graph-ql-client/internal/version.Version=<git describe>"
package version

import (
	"runtime"
	"runtime/debug"
)

// Version is overridden by the linker; "dev" marks a build that was not made through the Makefile.
var Version = "dev"

// ProtocolVersion is the bridge protocol version.
const ProtocolVersion = 1

// Info is what `wiz-graph-client version` prints.
type Info struct {
	Version    string
	Revision   string // vcs.revision, "unknown" when the build has none
	Modified   string // vcs.modified: "true", "false" or "unknown"
	GoVersion  string
	GoOS       string
	GoArch     string
	Modules    []string // path@version of every module in the build, main module first
	CGOEnabled string
	BuildFlags []string
}

// Read assembles Info from debug.ReadBuildInfo.
func Read() Info {
	bi, ok := debug.ReadBuildInfo()
	return fromBuildInfo(bi, ok)
}

func fromBuildInfo(bi *debug.BuildInfo, ok bool) Info {
	in := Info{Version: Version, Revision: "unknown", Modified: "unknown", GoVersion: runtime.Version(),
		GoOS: runtime.GOOS, GoArch: runtime.GOARCH, CGOEnabled: "unknown"}
	if !ok {
		return in
	}
	if bi.Main.Path != "" {
		in.Modules = append(in.Modules, bi.Main.Path+"@"+bi.Main.Version)
	}
	for _, d := range bi.Deps {
		in.Modules = append(in.Modules, d.Path+"@"+d.Version)
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			in.Revision = s.Value
		case "vcs.modified":
			in.Modified = s.Value
		case "CGO_ENABLED":
			in.CGOEnabled = s.Value
		case "-trimpath", "-ldflags", "-buildmode", "DefaultGODEBUG":
			in.BuildFlags = append(in.BuildFlags, s.Key+"="+s.Value)
		}
	}
	return in
}
