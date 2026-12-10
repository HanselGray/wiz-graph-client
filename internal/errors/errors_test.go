// SPDX-License-Identifier: Apache-2.0

package wizerr

import (
	"errors"
	"fmt"
	"testing"
)

func TestExitStatusTableIsTheProtocolTable(t *testing.T) {
	want := map[Code]int{
		Usage: 2, ReadOnlyRefused: 3, AuthRequired: 4, GatewayBlock: 5, HTTPError: 6, GraphQLError: 7, RetryExhausted: 8,
		RedirectBlocked: 9, ConfigInvalid: 10, OutputExists: 11, LocalFSRefused: 12, LimitExceeded: 13, Deadline: 14,
		ProtocolMismatch: 15, Internal: 70,
	}
	if len(Codes()) != len(want) {
		t.Fatalf("%d codes", len(Codes()))
	}
	prev := 0
	for _, c := range Codes() {
		if ExitStatus(c) != want[c] || ExitStatus(c) <= prev {
			t.Errorf("%s: %d", c, ExitStatus(c))
		}
		prev = ExitStatus(c)
		back, ok := CodeForStatus(ExitStatus(c))
		if !ok || back != c {
			t.Errorf("round trip %s", c)
		}
	}
	if ExitStatus("NOPE") != 70 {
		t.Fatal("an unknown code is INTERNAL")
	}
	for _, n := range []int{0, 1, 16, 255} {
		if _, ok := CodeForStatus(n); ok {
			t.Errorf("status %d must not map to a code", n)
		}
	}
}

func TestErrorBehaviour(t *testing.T) {
	e := New(AuthRequired, "message").WithDetail("kind", "not_authenticated").WithDetail("status", 401)
	if e.Error() != "message" || e.Kind() != "not_authenticated" || e.Detail["status"] != 401 {
		t.Fatalf("%+v", e)
	}
	if New(HTTPError, "x").Kind() != "" {
		t.Fatal("no kind")
	}
	if (&Error{Code: HTTPError, Detail: map[string]any{"kind": 5}}).Kind() != "" {
		t.Fatal("a non-string kind is ignored")
	}
	wrapped := fmt.Errorf("context: %w", e)
	if Of(wrapped) != e || CodeOf(wrapped) != AuthRequired {
		t.Fatal("errors.As through wrapping")
	}
	if Of(errors.New("plain")) != nil || CodeOf(errors.New("plain")) != Internal || CodeOf(nil) != Internal {
		t.Fatal("a non-wiz error is INTERNAL")
	}
	// the message never includes the detail
	if fmt.Sprint(e) != "message" || fmt.Sprintf("%v", wrapped) != "context: message" {
		t.Fatal("the detail leaked into the text")
	}
}
