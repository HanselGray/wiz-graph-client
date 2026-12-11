// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

// Benchmarks of the whole command path, in process, against the fake Wiz on loopback (TLS, CONNECT proxy and all).  Run with
//
//	go test ./cmd/wiz-graph-client -run '^$' -bench . -benchmem
//
// The numbers include the fake server's own work, but the server only writes a prebuilt byte slice, so a change in allocs/op or
// bytes/op between two runs of the same benchmark is the client's.  Nothing here leaves the machine.

// counter is a stdout that only counts, so the benchmark does not measure the growth of a buffer of its own.
type counter struct{ n int }

func (c *counter) Write(p []byte) (int, error) { c.n += len(p); return len(p), nil }

func benchEnv(b *testing.B) {
	b.Helper()
	h := testutil.NewHome(b)
	testutil.Default.Reset()
	b.Cleanup(testutil.Default.Reset)
	h.WriteCache(b, map[string]any(testutil.GoodCache("B", "https://api.us17.app.wiz.io/graphql")))
	b.Setenv("GODEBUG", "")
	b.Setenv("GOTRACEBACK", "")
}

// bigData is a GraphQL response whose data value is about size bytes: records of roughly 700 bytes.  mixed puts a non-ASCII character
// in every 50th record, as real asset names and descriptions have.
func bigData(size int, mixed bool) []byte {
	var sb strings.Builder
	sb.WriteString(`{"data":{"items":[`)
	pad := strings.Repeat("lorem ipsum dolor sit amet ", 20)
	for i := 0; sb.Len() < size; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		extra := ""
		if mixed && i%50 == 0 {
			extra = " café nại"
		}
		sb.WriteString(`{"id":"` + strconv.Itoa(i) + `","name":"asset-` + strconv.Itoa(i) + extra + `","description":"` + pad + `","tags":["a","b"],"n":` + strconv.Itoa(i) + `}`)
	}
	sb.WriteString(`]}}`)
	return []byte(sb.String())
}

func BenchmarkQueryLargeResponse(b *testing.B) {
	for _, c := range []struct {
		name          string
		size          int
		mixed         bool
		contentLength bool
		compact       bool
	}{
		{"10MB-compact-chunked", 10 << 20, false, false, true},
		{"10MB-compact-content-length", 10 << 20, false, true, true},
		{"10MB-compact-mixed", 10 << 20, true, false, true},
		{"10MB-indent-chunked", 10 << 20, false, false, false},
		{"60MB-compact-chunked", 60 << 20, false, false, true},
		{"60MB-compact-content-length", 60 << 20, false, true, true},
		{"60MB-indent-chunked", 60 << 20, false, false, false},
	} {
		b.Run(c.name, func(b *testing.B) {
			benchEnv(b)
			body := bigData(c.size, c.mixed)
			testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if c.contentLength {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				}
				_, _ = w.Write(body)
			})
			args := []string{"query", "-f", "-"}
			if c.compact {
				args = append(args, "--compact")
			}
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var out counter
				if st := run(args, strings.NewReader("{ items { id } }"), &out, io.Discard); st != 0 {
					b.Fatalf("exit %d", st)
				}
				if out.n < c.size {
					b.Fatalf("short output %d", out.n)
				}
			}
		})
	}
}

// issueNodes returns n pre-built issue-shaped nodes with every field the benchmark selects.
func issueNodes(n int) []string {
	nodes := make([]string, n)
	desc := strings.Repeat("The resource is reachable from the internet and holds data. ", 5)
	for i := range nodes {
		id := strconv.Itoa(i)
		nodes[i] = `{"id":"iss-` + id + `","severity":"HIGH","status":"OPEN","type":"TOXIC_COMBINATION","createdAt":"2026-12-01T10:00:00Z",` +
			`"updatedAt":"2026-12-02T10:00:00Z","description":"` + desc + `","sourceRules":[{"id":"r-1","name":"Public bucket with sensitive data"}],` +
			`"entitySnapshot":{"id":"e-` + id + `","name":"bucket-` + id + `","providerId":"arn:aws:s3:::bucket-` + id + `"},"projects":[{"id":"p1","name":"Platform"},{"id":"p2","name":"Data"}]}`
	}
	return nodes
}

const benchFields = "id,severity,status,type,createdAt,updatedAt,description,sourceRules.name,entitySnapshot.name,entitySnapshot.providerId,projects.name"

func BenchmarkPresetAll(b *testing.B) {
	const total = 10000 // 20 pages of 500
	nodes := issueNodes(total)
	// every page the client can ask for is built once, outside the timed loop
	pages := map[string][]byte{}
	var mu sync.Mutex
	pageFor := func(off, first int) []byte {
		key := strconv.Itoa(off) + ":" + strconv.Itoa(first)
		mu.Lock()
		defer mu.Unlock()
		if p, ok := pages[key]; ok {
			return p
		}
		end := min(off+first, total)
		body := `{"data":{"issuesV2":{"totalCount":` + strconv.Itoa(total) + `,"pageInfo":{"hasNextPage":` + strconv.FormatBool(end < total) +
			`,"endCursor":"c` + strconv.Itoa(end) + `"},"nodes":[` + strings.Join(nodes[off:end], ",") + `]}}}`
		pages[key] = []byte(body)
		return pages[key]
	}
	for _, format := range []string{"json", "jsonl", "tsv"} {
		b.Run(format, func(b *testing.B) {
			benchEnv(b)
			testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var req struct {
					Variables struct {
						First int    `json:"first"`
						After string `json:"after"`
					}
				}
				_ = json.Unmarshal(raw, &req)
				off := 0
				if req.Variables.After != "" {
					off, _ = strconv.Atoi(strings.TrimPrefix(req.Variables.After, "c"))
				}
				body := pageFor(off, req.Variables.First)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			})
			var size int
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var out counter
				if st := run([]string{"issues", "--all", "--format", format, "--fields", benchFields}, strings.NewReader(""), &out, io.Discard); st != 0 {
					b.Fatalf("exit %d", st)
				}
				size = out.n
			}
			b.SetBytes(int64(size))
		})
	}
}
