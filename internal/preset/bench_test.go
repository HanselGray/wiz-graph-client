// SPDX-License-Identifier: Apache-2.0

package preset

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
)

// Benchmarks of the paging and output code alone: the Sender is an in-memory fake, so nothing but this package is measured.
//
//	go test ./internal/preset -run '^$' -bench . -benchmem

type discard struct{ n int }

func (d *discard) Write(p []byte) (int, error) { d.n += len(p); return len(p), nil }

// benchServer serves total issue-shaped records in pages of the size asked for.  Each distinct page is built once.
func benchServer(total int) Sender {
	desc := strings.Repeat("The resource is reachable from the internet and holds data. ", 5)
	nodes := make([]string, total)
	for i := range nodes {
		id := strconv.Itoa(i)
		nodes[i] = `{"id":"iss-` + id + `","severity":"HIGH","status":"OPEN","type":"TOXIC_COMBINATION","createdAt":"2026-12-01T10:00:00Z",` +
			`"updatedAt":"2026-12-02T10:00:00Z","description":"` + desc + `","sourceRules":[{"id":"r-1","name":"Public bucket with sensitive data"}],` +
			`"entitySnapshot":{"id":"e-` + id + `","name":"bucket-` + id + `","providerId":"arn:aws:s3:::bucket-` + id + `"},"projects":[{"id":"p1","name":"Platform"},{"id":"p2","name":"Data"}]}`
	}
	pages := map[string]json.RawMessage{}
	return func(doc string, vars json.RawMessage) (json.RawMessage, error) {
		var v struct {
			First int    `json:"first"`
			After string `json:"after"`
		}
		_ = json.Unmarshal(vars, &v)
		off := 0
		if v.After != "" {
			off, _ = strconv.Atoi(strings.TrimPrefix(v.After, "c"))
		}
		end := min(off+v.First, total)
		key := strconv.Itoa(off) + ":" + strconv.Itoa(end)
		if p, ok := pages[key]; ok {
			return p, nil
		}
		body := `{"issuesV2":{"totalCount":` + strconv.Itoa(total) + `,"pageInfo":{"hasNextPage":` + strconv.FormatBool(end < total) +
			`,"endCursor":"c` + strconv.Itoa(end) + `"},"nodes":[` + strings.Join(nodes[off:end], ",") + `]}}`
		pages[key] = json.RawMessage(body)
		return pages[key], nil
	}
}

var benchFields = strings.Split("id,severity,status,type,createdAt,updatedAt,description,sourceRules.name,entitySnapshot.name,entitySnapshot.providerId,projects.name", ",")

// BenchmarkRunAll is --all over 20 pages of 500 records.
func BenchmarkRunAll(b *testing.B) {
	for _, format := range Formats {
		b.Run(format, func(b *testing.B) {
			plan, err := Build("issues", Params{}, benchFields)
			if err != nil {
				b.Fatal(err)
			}
			send := benchServer(10000)
			var out discard
			if err := plan.Run(send, Options{All: true, Format: format}, &out, io.Discard); err != nil { // fills the page cache
				b.Fatal(err)
			}
			b.SetBytes(int64(out.n))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var out discard
				if err := plan.Run(send, Options{All: true, Format: format}, &out, io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
