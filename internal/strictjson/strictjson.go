// SPDX-License-Identifier: Apache-2.0

// Package strictjson is the one strict JSON reader: it rejects duplicate object keys, trailing data, invalid
// UTF-8, and nesting deeper than a caller-chosen limit.  encoding/json accepts duplicate keys silently, so the check
// walks json.Decoder tokens.  It is used for the bridge request (stdin) and for variables, and is a fuzz target.
//
// Numbers are never decoded to float64: callers that need a value use json.Number, and callers that forward a
// value use the compacted original text, so integers re-serialize verbatim.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// Errors returned by the reader.  They carry no input text.
var (
	ErrInvalidUTF8 = errors.New("JSON is not valid UTF-8")
	ErrSyntax      = errors.New("JSON syntax error")
	ErrDuplicate   = errors.New("JSON object has a duplicate key")
	ErrDepth       = errors.New("JSON nesting is too deep")
	ErrTrailing    = errors.New("JSON has data after the first value")
	ErrTooLarge    = errors.New("JSON input is too large")
	ErrEmpty       = errors.New("JSON input is empty")
)

// ReadAll reads at most max bytes from r and fails with ErrTooLarge when there is more (the limit is enforced before
// the whole input is held in memory).
func ReadAll(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Validate checks data as exactly one JSON value with no duplicate keys and nesting of at most maxDepth levels
// (each object or array counts one).
func Validate(data []byte, maxDepth int) error {
	_, err := walk(data, maxDepth, false)
	return err
}

// Decode is Validate plus the decoded tree: map[string]any, []any, string, json.Number, bool, nil.
func Decode(data []byte, maxDepth int) (any, error) {
	return walk(data, maxDepth, true)
}

// Compact validates data (as Validate) and returns it with insignificant whitespace removed.
func Compact(data []byte, maxDepth int) ([]byte, error) {
	if err := Validate(data, maxDepth); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, data); err != nil {
		return nil, ErrSyntax
	}
	return buf.Bytes(), nil
}

type frame struct {
	isObject bool
	expKey   bool
	keys     map[string]struct{}
	obj      map[string]any
	arr      []any
	key      string
}

func walk(data []byte, maxDepth int, build bool) (result any, err error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrEmpty
	}
	if !utf8.Valid(data) {
		return nil, ErrInvalidUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []*frame

	// deliver hands a finished value to the enclosing container, or makes it the result.
	deliver := func(v any) {
		if len(stack) == 0 {
			result = v
			return
		}
		top := stack[len(stack)-1]
		if !build {
			return
		}
		if top.isObject {
			top.obj[top.key] = v
		} else {
			top.arr = append(top.arr, v)
		}
	}

	done := false
	for !done {
		tok, terr := dec.Token()
		if terr != nil {
			return nil, ErrSyntax
		}
		// object keys arrive as string tokens while a frame expects a key
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.isObject && top.expKey && tok != json.Delim('}') {
				k, ok := tok.(string)
				if !ok {
					return nil, ErrSyntax
				}
				if _, dup := top.keys[k]; dup {
					return nil, ErrDuplicate
				}
				top.keys[k] = struct{}{}
				top.key = k
				top.expKey = false
				continue
			}
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) >= maxDepth {
					return nil, ErrDepth
				}
				f := &frame{isObject: t == '{', expKey: t == '{'}
				if f.isObject {
					f.keys = map[string]struct{}{}
					if build {
						f.obj = map[string]any{}
					}
				}
				stack = append(stack, f)
			default: // '}' or ']'
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				var v any
				if build {
					if top.isObject {
						v = top.obj
					} else {
						if top.arr == nil {
							top.arr = []any{}
						}
						v = top.arr
					}
				}
				deliver(v)
				if len(stack) > 0 && stack[len(stack)-1].isObject {
					stack[len(stack)-1].expKey = true
				}
				if len(stack) == 0 {
					done = true
				}
			}
		default:
			deliver(tok)
			if len(stack) > 0 && stack[len(stack)-1].isObject {
				stack[len(stack)-1].expKey = true
			}
			if len(stack) == 0 {
				done = true
			}
		}
	}
	if _, terr := dec.Token(); terr != io.EOF {
		return nil, ErrTrailing
	}
	return result, nil
}
