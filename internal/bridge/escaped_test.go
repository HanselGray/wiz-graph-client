package bridge

import (
	"net/http"
	"strings"
	"testing"

	"github.com/HanselGray/wiz-graph-ql-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

// the review the fix / the control: a page whose raw size is under the 64 MiB cap but whose escaped form is over it (a page of 2-byte
// characters escapes to three times the size) is refused by the binary with LIMIT_EXCEEDED, so the Python bridge's own
// stdout cap (64 MiB + 1 MiB) is never the one that trips.
func TestAnEscapedPageOverTheCapIsRefusedByTheBinary(t *testing.T) {
	r := newRig(t)
	const n = 15 * 1024 * 1024 // 30 MiB raw, 90 MiB escaped
	body := `{"data":{"s":"` + strings.Repeat("é", n) + `"}}`
	if len(body) >= config.MaxResponseBytes {
		t.Fatal("the test page must be under the raw cap")
	}
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	res := r.run("gql", gqlReq("query { a }", ""))
	e := res.fail(t, wizerr.LimitExceeded)
	if !strings.Contains(e.Error.Message, "once escaped") || len(res.stdout) > 4096 {
		t.Fatalf("%q (stdout %d bytes)", e.Error.Message, len(res.stdout))
	}
	// just under the escaped cap still passes: 10 MiB of 2-byte characters escape to 30 MiB
	small := `{"data":{"s":"` + strings.Repeat("é", 10*1024*1024) + `"}}`
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) { _, _ = w.Write([]byte(small)) })
	if out := r.run("gql", gqlReq("query { a }", "")); out.status != 0 || !out.env(t).OK {
		t.Fatalf("status %d", out.status)
	}
	_ = testutil.Default
}
