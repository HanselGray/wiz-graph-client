// SPDX-License-Identifier: Apache-2.0

package gate

import (
	"errors"
	"regexp"
	"strings"
)

// An independent, hand-written reference gate: a lexer plus a
// bracket-and-definition state machine, with the top-level definition decided from the FIRST token of each definition.
// It is the in-process oracle for the fuzz target and for the unit differential test.  It is deliberately a
// different design from the gate under test: it never builds an AST.  graphql-core is used as a second oracle
// by scripts/differential-gate.py over a generated corpus.

type pyTok struct{ kind, text string }

var (
	pyName   = regexp.MustCompile(`\A[_A-Za-z][_0-9A-Za-z]*`)
	pyNum    = regexp.MustCompile(`\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?`)
	pyEscU   = regexp.MustCompile(`\Au(?:[0-9A-Fa-f]{4}|\{[0-9A-Fa-f]{1,8}\})`)
	pyBOM    = "\ufeff"
	errPyLex = errors.New("lex")
)

func pyLexDoc(doc string) ([]pyTok, error) {
	var toks []pyTok
	n := len(doc)
	for i := 0; i < n; {
		c := doc[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case strings.HasPrefix(doc[i:], pyBOM):
			i += len(pyBOM)
		case c == '#':
			j := n
			for _, stop := range []string{"\n", "\r"} {
				if k := strings.Index(doc[i:], stop); k != -1 && i+k < j {
					j = i + k
				}
			}
			i = j
		case strings.IndexByte("!$()[]{}:=@", c) >= 0:
			toks = append(toks, pyTok{"punct", string(c)})
			i++
		case c == '.':
			if strings.HasPrefix(doc[i:], "...") {
				toks = append(toks, pyTok{"spread", "..."})
				i += 3
			} else {
				return nil, errPyLex
			}
		case c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
			m := pyName.FindString(doc[i:])
			toks = append(toks, pyTok{"name", m})
			i += len(m)
		case c == '-' || (c >= '0' && c <= '9'):
			m := pyNum.FindString(doc[i:])
			if m == "" {
				return nil, errPyLex
			}
			i += len(m)
			if i < n && (doc[i] == '.' || doc[i] == '_' || (doc[i] >= '0' && doc[i] <= '9') || (doc[i] >= 'a' && doc[i] <= 'z') || (doc[i] >= 'A' && doc[i] <= 'Z')) {
				return nil, errPyLex
			}
			kind := "int"
			if strings.ContainsAny(m, ".eE") {
				kind = "float"
			}
			toks = append(toks, pyTok{kind, m})
		case c == '"':
			if strings.HasPrefix(doc[i:], `"""`) {
				j := i + 3
				for {
					k := strings.Index(doc[j:], `"""`)
					if k == -1 {
						return nil, errPyLex
					}
					if k > 0 && doc[j+k-1] == '\\' { // \""" is an escaped triple quote
						j = j + k + 3
						continue
					}
					j = j + k + 3
					break
				}
				toks = append(toks, pyTok{"block", ""})
				i = j
			} else {
				j := i + 1
				for {
					for j < n && doc[j] != '"' && doc[j] != '\\' && doc[j] != '\n' && doc[j] != '\r' {
						j++
					}
					if j >= n || doc[j] == '\n' || doc[j] == '\r' {
						return nil, errPyLex
					}
					if doc[j] == '"' {
						break
					}
					if j+1 < n && strings.IndexByte(`"\/bfnrt`, doc[j+1]) >= 0 {
						j += 2
					} else {
						m := pyEscU.FindString(doc[j+1:])
						if m == "" {
							return nil, errPyLex
						}
						j += 1 + len(m)
					}
				}
				toks = append(toks, pyTok{"string", ""})
				i = j + 1
			}
		default:
			return nil, errPyLex
		}
	}
	return toks, nil
}

var pyControl = regexp.MustCompile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\u0080|[\u0081-\u009f]")

// pyVerdict is the oracle's answer.  unsafe is true when the oracle says "this document has a definition that is not a
// query" or "not exactly one operation": the Go gate must never accept such a document.
type pyVerdict struct {
	ok     bool
	unsafe bool
	why    string
}

func pyCheckDoc(doc string, opName *string) pyVerdict {
	if len(doc) > 256*1024 {
		return pyVerdict{why: "size"}
	}
	if pyControl.MatchString(doc) {
		return pyVerdict{why: "control"}
	}
	toks, err := pyLexDoc(doc)
	if err != nil {
		return pyVerdict{why: "lex"}
	}
	const (
		def = iota
		qhead
		fname
		fon
		ftype
		fhead
		body
	)
	closer := map[string]string{"(": ")", "[": "]", "{": "}"}
	state := def
	var stack []string
	ops := 0
	opNameSeen := ""
	prev := ""
	for _, t := range toks {
		if len(toks) > 50_000 {
			return pyVerdict{why: "tokens"}
		}
		if t.kind == "spread" && state != body {
			return pyVerdict{why: "spread"}
		}
		if len(stack) > 0 {
			if t.kind == "punct" {
				if c, isOpen := closer[t.text]; isOpen {
					stack = append(stack, c)
					if len(stack) > 32 {
						return pyVerdict{why: "nesting"}
					}
				} else if t.text == ")" || t.text == "]" || t.text == "}" {
					if stack[len(stack)-1] != t.text {
						return pyVerdict{why: "unbalanced"}
					}
					stack = stack[:len(stack)-1]
					if len(stack) == 0 && state == body {
						state = def
					}
				}
			}
			continue
		}
		switch state {
		case def:
			switch {
			case t.kind == "name" && t.text == "query":
				ops++
				state, prev = qhead, "query"
			case t.kind == "name" && t.text == "fragment":
				state = fname
			case t.kind == "punct" && t.text == "{":
				ops++
				state = body
				stack = append(stack, "}")
			default:
				return pyVerdict{unsafe: t.kind == "name" && (t.text == "mutation" || t.text == "subscription"), why: "top-level definition"}
			}
		case fname:
			if t.kind != "name" || t.text == "on" {
				return pyVerdict{why: "fragment"}
			}
			state = fon
		case fon:
			if t.kind != "name" || t.text != "on" {
				return pyVerdict{why: "fragment"}
			}
			state = ftype
		case ftype:
			if t.kind != "name" {
				return pyVerdict{why: "fragment"}
			}
			state, prev = fhead, "type"
		default: // qhead or fhead
			switch {
			case t.kind == "punct" && t.text == "{":
				state = body
				stack = append(stack, "}")
			case t.kind == "punct" && t.text == "(":
				stack = append(stack, ")")
				prev = "paren"
			case t.kind == "punct" && t.text == "@":
				prev = "@"
			case t.kind == "name" && state == qhead && prev == "query":
				opNameSeen, prev = t.text, "opname"
			case t.kind == "name" && prev == "@":
				prev = "dname"
			default:
				return pyVerdict{why: "header"}
			}
		}
	}
	if state != def {
		return pyVerdict{why: "unbalanced"}
	}
	if ops != 1 {
		return pyVerdict{unsafe: ops > 1, why: "ops"}
	}
	if opName != nil && *opName != opNameSeen {
		return pyVerdict{why: "operationName"}
	}
	return pyVerdict{ok: true}
}
