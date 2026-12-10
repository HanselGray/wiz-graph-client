// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

// The overview stays small enough to read at the start of every agent session.  The budget grows only with a new command.
func TestOverviewHelpIsShortAndNamesEveryCommand(t *testing.T) {
	text := helpText("")
	if len(text) > 1400 {
		t.Errorf("overview help is %d bytes; keep it under 1400", len(text))
	}
	for _, c := range commands {
		if !strings.Contains(text, "\n"+c.Name) {
			t.Errorf("overview lacks command %s", c.Name)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if len(line) > 200 {
			t.Errorf("help line over 200 bytes: %q", line)
		}
	}
}

func TestEveryCommandHasHelpThatExitsZero(t *testing.T) {
	clean(t)
	setup(t)
	for _, c := range commands {
		forms := [][]string{{"help", c.Name}, {c.Name, "--help"}, {c.Name, "-h"}}
		if c.Name == "help" {
			forms = forms[:1]
		}
		for _, args := range forms {
			st, out, errs := do(t, "", args...)
			if st != 0 || errs != "" || !strings.Contains(out, "wiz-graph-client "+c.Name) {
				t.Errorf("%v: %d %q %q", args, st, out, errs)
			}
		}
	}
}

func TestHelpJSONIsOneASCIILineWithEveryCommandAndExitCode(t *testing.T) {
	clean(t)
	setup(t)
	for _, args := range [][]string{{"help", "--json"}, {"--help", "--json"}, {"-h", "--json"}} {
		st, out, errs := do(t, "", args...)
		if st != 0 || errs != "" || strings.Count(out, "\n") != 1 {
			t.Fatalf("%v: %d %q %q", args, st, out, errs)
		}
		for i := 0; i < len(out)-1; i++ {
			if out[i] < 0x20 || out[i] >= 0x7f {
				t.Fatalf("%v: byte %#x in the JSON help", args, out[i])
			}
		}
		var doc struct {
			Tool     string
			Protocol int
			Commands []struct {
				Name  string
				Flags []struct{ Name, Type, Desc string }
			}
			Input, Output []string
			ExitCodes     []struct {
				Status int
				Code   string
				Fix    string
			} `json:"exit_codes"`
			Env map[string]string
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Tool != "wiz-graph-client" || doc.Protocol != 1 || len(doc.Commands) != len(commands) || len(doc.Input) == 0 || len(doc.Output) == 0 || len(doc.Env) != len(envVars) {
			t.Errorf("%v: incomplete document: %+v", args, doc)
		}
		if len(doc.ExitCodes) != len(wizerr.Codes()) {
			t.Errorf("exit codes: %d listed, %d defined", len(doc.ExitCodes), len(wizerr.Codes()))
		}
		for _, e := range doc.ExitCodes {
			if e.Fix == "" || wizerr.ExitStatus(wizerr.Code(e.Code)) != e.Status {
				t.Errorf("exit code row %+v", e)
			}
		}
		for _, c := range doc.Commands {
			for _, f := range c.Flags {
				if f.Name == "" || f.Desc == "" || (f.Type != "string" && f.Type != "bool" && f.Type != "int" && f.Type != "csv" && f.Type != "repeat") {
					t.Errorf("%s: flag %+v", c.Name, f)
				}
			}
		}
	}
	// one command only, and the flag may come after --json
	st, out, _ := do(t, "", "query", "--json", "--help")
	var one struct{ Commands []struct{ Name string } }
	if err := json.Unmarshal([]byte(out), &one); st != 0 || err != nil || len(one.Commands) != 1 || one.Commands[0].Name != "query" {
		t.Fatalf("%d %q %v", st, out, err)
	}
}

func TestEveryErrorCodeHasAFixHint(t *testing.T) {
	for _, c := range wizerr.Codes() {
		if strings.TrimSpace(fixHints[c]) == "" {
			t.Errorf("no fix hint for %s", c)
		}
	}
}

// No flag, in any command or group, may carry a credential: the client reads tokens only from its cache.
func TestNoFlagCanCarryACredential(t *testing.T) {
	var all []flagSpec
	for _, c := range commands {
		all = append(all, c.allFlags()...)
	}
	for _, g := range flagGroups {
		all = append(all, g...)
	}
	for _, f := range all {
		n := strings.ToLower(f.Name)
		for _, bad := range []string{"token", "secret", "password", "bearer", "credential", "cookie", "authorization"} {
			if strings.Contains(n, bad) {
				t.Errorf("flag --%s looks like a credential carrier", f.Name)
			}
		}
	}
}

// The FlagSet is built from the table, so each table flag parses and none is missing.
func TestEveryTableFlagParses(t *testing.T) {
	for _, c := range commands {
		for _, f := range c.allFlags() {
			arg := "--" + f.Name
			var args []string
			switch f.Type {
			case "bool":
				args = []string{arg}
			case "int":
				args = []string{arg, "3"}
			default:
				args = []string{arg, "x"}
			}
			v, err := parseFlags(c, args)
			if err != nil {
				t.Errorf("%s %v: %v", c.Name, args, err)
				continue
			}
			if !v.set(f.Name) {
				t.Errorf("%s: --%s not recorded as set", c.Name, f.Name)
			}
		}
	}
}

func TestUsageErrorsAreOneLineAndSayHowToFixThem(t *testing.T) {
	clean(t)
	setup(t)
	cases := []struct {
		args []string
		want string
	}{
		{nil, "commands: login init query"},
		{[]string{"nope"}, "unknown command nope; commands:"},
		{[]string{"query"}, "-f is required. usage: wiz-graph-client query -f <file|->"},
		{[]string{"query", "-f"}, "flag -f needs a value"},
		{[]string{"query", "-f", "x", "--bogus"}, "unknown flag --bogus; valid flags: -f --vars --op"},
		{[]string{"query", "x"}, "unexpected argument x"},
		{[]string{"init"}, "--workspace is required"},
		{[]string{"login", "--token", "SECRET"}, "unknown flag --token"},
		{[]string{"help", "nope"}, "unknown command nope"},
		{[]string{"help", "query", "extra"}, "unexpected argument extra"},
		{[]string{"query", "-f", "-", "--vars", "-"}, "put the variables in a file"},
	}
	for _, c := range cases {
		st, out, errs := do(t, "", c.args...)
		if st != 2 || out != "" || strings.Count(errs, "\n") != 1 || !strings.HasPrefix(errs, "wiz-graph-client: USAGE: ") || !strings.Contains(errs, c.want) {
			t.Errorf("%v: %d %q %q", c.args, st, out, errs)
		}
		if strings.Contains(errs, "SECRET") {
			t.Errorf("%v: the value of a refused flag was echoed: %q", c.args, errs)
		}
	}
}

func TestErrorLinesAreOneLineAndCarryAFixWhereTheMessageDoesNotSayIt(t *testing.T) {
	var b bytes.Buffer
	body := "{\n  \"errors\": [\n    {\n      \"message\": \"Field 'x' is not defined\"\n    }\n  ]\n}"
	st := finish(wizerr.New(wizerr.GraphQLError, "GraphQL errors:").WithDetail("body", body), &b)
	line := b.String()
	if st != 7 || strings.Count(line, "\n") != 1 || !strings.Contains(line, `{"errors":[{"message":"Field 'x' is not defined"}]}`) || !strings.Contains(line, "Fix: fix the field") {
		t.Fatalf("%d %q", st, line)
	}
	b.Reset()
	finish(wizerr.New(wizerr.ReadOnlyRefused, "document refused: operation \"mutation\" is not allowed (only query)"), &b)
	if !strings.Contains(b.String(), "Fix: send exactly one query operation") {
		t.Fatalf("%q", b.String())
	}
	// a message that already says what to run is not given a second hint
	b.Reset()
	finish(wizerr.New(wizerr.AuthRequired, "log in again; run: wiz-graph-client login"), &b)
	if strings.Contains(b.String(), "Fix:") {
		t.Fatalf("%q", b.String())
	}
	// a body that is not JSON (it was truncated) still ends up on one line
	if got := oneLine("{\n  \"a\": \"b\n...[truncated]"); strings.Contains(got, "\n") {
		t.Fatalf("%q", got)
	}
}

func TestQueryCompactPrintsOneLine(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("C", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	st, out, errs := do(t, "{ projects { totalCount } }", "query", "-f", "-", "--compact")
	if st != 0 || errs != "" || strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, `{"projects":{`) {
		t.Fatalf("%d %q %q", st, out, errs)
	}
}
