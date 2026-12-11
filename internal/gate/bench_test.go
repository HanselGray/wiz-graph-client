// SPDX-License-Identifier: Apache-2.0

package gate

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// Benchmarks of the gate on a preset-sized document (sent once per page by --all) and on a document close to the size limit.
//
//	go test ./internal/gate -run '^$' -bench . -benchmem

const presetDoc = `query WgcIssues($first:Int,$after:String,$filterBy:IssueFilters,$orderBy:IssueOrder){issuesV2(first:$first,after:$after,filterBy:$filterBy,orderBy:$orderBy){totalCount pageInfo{hasNextPage endCursor} nodes{id severity status type createdAt updatedAt description sourceRules{name} entitySnapshot{name providerId} projects{name}}}}`

const presetVars = `{"filterBy":{"status":["OPEN","IN_PROGRESS"]},"orderBy":{"field":"SEVERITY","direction":"DESC"},"first":500,"after":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`

// largeDoc is a query of about size bytes made of aliased selections, with a string argument now and then.
func largeDoc(size int) string {
	var sb strings.Builder
	sb.WriteString("query Big {")
	for i := 0; sb.Len() < size; i++ {
		n := strconv.Itoa(i)
		sb.WriteString(" a" + n + ": issuesV2(first: 5, filterBy: {search: \"term " + n + "\"}) { totalCount nodes { id severity } }")
	}
	sb.WriteString(" }")
	return sb.String()
}

func BenchmarkCheckPresetDoc(b *testing.B) {
	b.SetBytes(int64(len(presetDoc)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Check(presetDoc, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildRequestBodyPresetDoc(b *testing.B) {
	vars := json.RawMessage(presetVars)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := BuildRequestBody(presetDoc, vars, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheckLargeDoc(b *testing.B) {
	doc := largeDoc(200 << 10)
	if _, err := Check(doc, nil); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(doc)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Check(doc, nil); err != nil {
			b.Fatal(err)
		}
	}
}
