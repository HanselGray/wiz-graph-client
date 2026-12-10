// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime/debug"
	"testing"
)

func TestFromBuildInfo(t *testing.T) {
	bi := &debug.BuildInfo{
		Main: debug.Module{Path: "example/main", Version: "v1.2.3"},
		Deps: []*debug.Module{{Path: "example/dep", Version: "v0.1.0"}},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abc123"}, {Key: "vcs.modified", Value: "false"}, {Key: "CGO_ENABLED", Value: "0"},
			{Key: "-trimpath", Value: "true"}, {Key: "DefaultGODEBUG", Value: "x=1"}, {Key: "unrelated", Value: "y"},
		},
	}
	in := fromBuildInfo(bi, true)
	if in.Revision != "abc123" || in.Modified != "false" || in.CGOEnabled != "0" || len(in.Modules) != 2 || in.Modules[0] != "example/main@v1.2.3" || len(in.BuildFlags) != 2 {
		t.Fatalf("%+v", in)
	}
	none := fromBuildInfo(nil, false)
	if none.Revision != "unknown" || none.Modified != "unknown" || none.CGOEnabled != "unknown" || len(none.Modules) != 0 {
		t.Fatalf("%+v", none)
	}
	if in2 := fromBuildInfo(&debug.BuildInfo{}, true); len(in2.Modules) != 0 {
		t.Fatalf("%+v", in2)
	}
}
