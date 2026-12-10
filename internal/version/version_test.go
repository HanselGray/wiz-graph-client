// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestReadReportsTheBuildIdentity(t *testing.T) {
	in := Read()
	if in.Version != Version || in.GoVersion != runtime.Version() || in.GoOS != runtime.GOOS || in.GoArch != runtime.GOARCH {
		t.Fatalf("%+v", in)
	}
	if len(in.Modules) == 0 || !strings.Contains(in.Modules[0], "wiz-graph-ql-client") {
		t.Fatalf("the main module is listed first: %v", in.Modules)
	}
	if ProtocolVersion != 1 {
		t.Fatal("protocol version changed: a change is a protocol bump")
	}
}
