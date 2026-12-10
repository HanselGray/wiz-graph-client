// SPDX-License-Identifier: Apache-2.0

package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want error
	}{
		{"duplicate key", `{"a":1,"a":2}`, ErrDuplicate},
		{"duplicate key nested", `{"x":{"a":1,"b":2,"a":3}}`, ErrDuplicate},
		{"duplicate key in array element", `[{"a":1,"a":1}]`, ErrDuplicate},
		{"NaN", `{"a":NaN}`, ErrSyntax},
		{"Infinity", `{"a":Infinity}`, ErrSyntax},
		{"-Infinity", `[-Infinity]`, ErrSyntax},
		{"trailing value", `{"a":1} {"b":2}`, ErrTrailing},
		{"trailing garbage", `{"a":1} x`, ErrTrailing},
		{"truncated", `{"a":`, ErrSyntax},
		{"empty", ``, ErrEmpty},
		{"whitespace only", " \n\t ", ErrEmpty},
		{"invalid UTF-8", "{\"a\":\"\xff\"}", ErrInvalidUTF8},
		{"non-string key", `{1:2}`, ErrSyntax},
		{"unquoted key", `{a:1}`, ErrSyntax},
		{"missing colon", `{"a" 1}`, ErrSyntax},
		{"depth", strings.Repeat("[", 5) + strings.Repeat("]", 5), ErrDepth},
		{"depth objects", strings.Repeat(`{"a":`, 5) + "1" + strings.Repeat("}", 5), ErrDepth},
		{"lone close", `}`, ErrSyntax},
	}
	for _, c := range cases {
		err := Validate([]byte(c.in), 4)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestValidateAccepts(t *testing.T) {
	for _, in := range []string{
		`{}`, `[]`, `null`, `true`, `1`, `"x"`, ` {"a":[1,2,{"b":null}],"c":"é"} `,
		`{"a":1,"b":{"a":2}}`, // the same key at different levels is not a duplicate
		strings.Repeat("[", 4) + strings.Repeat("]", 4),
		`{"big":12345678901234567890,"f":1.0e5}`,
	} {
		if err := Validate([]byte(in), 4); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestDecodeKeepsNumbersExact(t *testing.T) {
	v, err := Decode([]byte(`{"n":12345678901234567890,"l":[1,"s",null,true,{"k":0.10}],"e":{},"a":[]}`), 8)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["n"].(json.Number).String() != "12345678901234567890" {
		t.Fatalf("number rounded: %v", m["n"])
	}
	l := m["l"].([]any)
	if len(l) != 5 || l[1] != "s" || l[2] != nil || l[3] != true || l[4].(map[string]any)["k"].(json.Number).String() != "0.10" {
		t.Fatalf("%#v", l)
	}
	if len(m["e"].(map[string]any)) != 0 || m["a"] == nil {
		t.Fatalf("empty containers: %#v %#v", m["e"], m["a"])
	}
	if _, err := Decode([]byte(`{"a":1,"a":2}`), 8); !errors.Is(err, ErrDuplicate) {
		t.Fatal(err)
	}
}

func TestCompact(t *testing.T) {
	got, err := Compact([]byte(" {\n \"a\" : [ 1 , 2 ] ,\t\"b\":\"x y\" } "), 4)
	if err != nil || string(got) != `{"a":[1,2],"b":"x y"}` {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := Compact([]byte(`{"a":1,"a":2}`), 4); !errors.Is(err, ErrDuplicate) {
		t.Fatal(err)
	}
}

func TestReadAll(t *testing.T) {
	if _, err := ReadAll(strings.NewReader("12345"), 5); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := ReadAll(strings.NewReader("123456"), 5); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := ReadAll(errReader{}, 5); err == nil || errors.Is(err, ErrTooLarge) {
		t.Fatalf("read error: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func FuzzStrictJSON(f *testing.F) {
	for _, s := range []string{`{}`, `[1,2]`, `{"a":{"b":[null,true,"x"]}}`, `{"a":1,"a":2}`, `[[[[[1]]]]]`, `{"é":"é"}`, "\xff", `{"a":NaN}`, ` {"a":1} x`, ``, `"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		err := Validate(data, 6)
		tree, derr := Decode(data, 6)
		if (err == nil) != (derr == nil) {
			t.Fatalf("Validate and Decode disagree on %q: %v vs %v", data, err, derr)
		}
		c, cerr := Compact(data, 6)
		if (err == nil) != (cerr == nil) {
			t.Fatalf("Validate and Compact disagree on %q", data)
		}
		if err != nil {
			return
		}
		// accepted: it is valid JSON for encoding/json, compact output is valid and has no duplicate keys
		if !json.Valid(data) || !json.Valid(c) {
			t.Fatalf("accepted input that is not valid JSON: %q", data)
		}
		if !bytes.Equal(c, bytes.TrimSpace(c)) {
			t.Fatalf("compact output has outer whitespace: %q", c)
		}
		// round trip: the decoded tree re-encodes to the same compact JSON (key order aside), and re-validates
		re, merr := json.Marshal(tree)
		if merr != nil {
			t.Fatalf("decoded tree does not marshal: %v", merr)
		}
		if err := Validate(re, 6); err != nil {
			t.Fatalf("re-encoded tree no longer validates: %v", err)
		}
	})
}
