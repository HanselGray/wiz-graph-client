// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"encoding/json"
	"testing"
)

// ErrorCase is one row of testdata/error-messages.json: the error the binary reports for a situation.
type ErrorCase struct {
	ID    string `json:"id"`
	Error struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Detail  map[string]any `json:"detail"`
	} `json:"error"`
}

// ErrorCases loads the fixture, keyed by case id.
func ErrorCases(t testing.TB) map[string]ErrorCase {
	t.Helper()
	var f struct {
		Cases []ErrorCase `json:"cases"`
	}
	if err := json.Unmarshal(ReadTestdata(t, "error-messages.json"), &f); err != nil {
		t.Fatal(err)
	}
	out := map[string]ErrorCase{}
	for _, c := range f.Cases {
		out[c.ID] = c
	}
	return out
}
