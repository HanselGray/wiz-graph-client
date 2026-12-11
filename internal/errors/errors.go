// SPDX-License-Identifier: Apache-2.0

// Package wizerr defines the one error type of the wiz client: a stable code, a sanitized one-line message and an
// optional detail map.  Library code returns these; only cmd/wiz-graph-client turns a code into an exit status.
//
// Messages and detail values are built only from constants and from strings that already passed through
// internal/sanitize.  Nothing here formats a token, and every message and string detail value goes through
// sanitize.Redact, so a credential that a peer echoed back cannot reach a message by any route.
package wizerr

import (
	"errors"
	"sort"

	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
)

// Code is a stable error code.  The set and the exit statuses are part of the bridge protocol; changing
// either one is a protocol version bump.
type Code string

// The code table.
const (
	Usage            Code = "USAGE"
	ReadOnlyRefused  Code = "READ_ONLY_REFUSED"
	AuthRequired     Code = "AUTH_REQUIRED"
	GatewayBlock     Code = "GATEWAY_BLOCK"
	HTTPError        Code = "HTTP_ERROR"
	GraphQLError     Code = "GRAPHQL_ERROR"
	RetryExhausted   Code = "RETRY_EXHAUSTED"
	RedirectBlocked  Code = "REDIRECT_BLOCKED"
	ConfigInvalid    Code = "CONFIG_INVALID"
	OutputExists     Code = "OUTPUT_EXISTS"
	LocalFSRefused   Code = "LOCAL_FS_REFUSED"
	LimitExceeded    Code = "LIMIT_EXCEEDED"
	Deadline         Code = "DEADLINE"
	ProtocolMismatch Code = "PROTOCOL_MISMATCH"
	Internal         Code = "INTERNAL"
)

var exitStatus = map[Code]int{
	Usage:            2,
	ReadOnlyRefused:  3,
	AuthRequired:     4,
	GatewayBlock:     5,
	HTTPError:        6,
	GraphQLError:     7,
	RetryExhausted:   8,
	RedirectBlocked:  9,
	ConfigInvalid:    10,
	OutputExists:     11,
	LocalFSRefused:   12,
	LimitExceeded:    13,
	Deadline:         14,
	ProtocolMismatch: 15,
	Internal:         70,
}

// ExitStatus is the process exit status for c.  An unknown code is INTERNAL (70).
func ExitStatus(c Code) int {
	if n, ok := exitStatus[c]; ok {
		return n
	}
	return exitStatus[Internal]
}

// CodeForStatus is the inverse of ExitStatus.  The bool is false for 0 and for an unknown status.
func CodeForStatus(n int) (Code, bool) {
	for c, v := range exitStatus {
		if v == n {
			return c, true
		}
	}
	return "", false
}

// Codes lists every code in exit-status order.
func Codes() []Code {
	out := make([]Code, 0, len(exitStatus))
	for c := range exitStatus {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return exitStatus[out[i]] < exitStatus[out[j]] })
	return out
}

// Error carries a code, a one-line sanitized message and sanitized detail values.
type Error struct {
	Code    Code
	Message string
	// Detail holds small sanitized values (strings, ints) such as "kind", "status", "via", "body", "where".
	Detail map[string]any
}

// Error implements the error interface.  It returns only the message, never the detail map.
func (e *Error) Error() string { return e.Message }

// New builds an Error with no detail.
func New(code Code, message string) *Error {
	return &Error{Code: code, Message: sanitize.Redact(message)}
}

// WithDetail returns e after setting one detail key.
func (e *Error) WithDetail(key string, value any) *Error {
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	if text, ok := value.(string); ok {
		value = sanitize.Redact(text)
	}
	e.Detail[key] = value
	return e
}

// Kind is the detail "kind" (a short machine-readable tag for callers), or "".
func (e *Error) Kind() string {
	if s, ok := e.Detail["kind"].(string); ok {
		return s
	}
	return ""
}

// Of returns the *Error inside err, or nil.
func Of(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return nil
}

// CodeOf is the code of err; anything that is not an *Error is INTERNAL.
func CodeOf(err error) Code {
	if e := Of(err); e != nil {
		return e.Code
	}
	return Internal
}
