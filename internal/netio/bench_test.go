// SPDX-License-Identifier: Apache-2.0

package netio

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/HanselGray/wiz-graph-client/internal/config"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

// Benchmarks of the response read through the fake Wiz on loopback.  The fake only writes a prebuilt slice, so a change in B/op
// between two runs is the client's.
//
//	go test ./internal/netio -run '^$' -bench . -benchmem

func BenchmarkPostJSONRead(b *testing.B) {
	for _, c := range []struct {
		name          string
		size          int
		contentLength bool
	}{
		{"1KB-content-length", 1 << 10, true},
		{"1MB-chunked", 1 << 20, false},
		{"1MB-content-length", 1 << 20, true},
		{"10MB-chunked", 10 << 20, false},
		{"10MB-content-length", 10 << 20, true},
		{"60MB-chunked", 60 << 20, false},
		{"60MB-content-length", 60 << 20, true},
	} {
		b.Run(c.name, func(b *testing.B) {
			testutil.NewHome(b)
			testutil.Default.Reset()
			b.Cleanup(testutil.Default.Reset)
			body := make([]byte, c.size)
			for i := range body {
				body[i] = 'a'
			}
			testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if c.contentLength {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				}
				_, _ = w.Write(body)
			})
			b.SetBytes(int64(c.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, err := PostJSON(context.Background(), goodURL, token, []byte(`{"query":"{a}"}`), 90*time.Second, config.MaxResponseBytes)
				if err != nil || len(r.Body) != c.size {
					b.Fatalf("%v", err)
				}
			}
		})
	}
}
