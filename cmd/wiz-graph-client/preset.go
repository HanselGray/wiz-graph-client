// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/HanselGray/wiz-graph-client/internal/auth"
	"github.com/HanselGray/wiz-graph-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/gate"
	"github.com/HanselGray/wiz-graph-client/internal/preset"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-client/internal/transport"
)

// cmdPreset runs one preset command: issues, vulns, accounts, projects, clusters, resource or graph-search.
func cmdPreset(name string, args []string, stdout, stderr io.Writer) error {
	c, _ := findCmd(name)
	v, err := parseCmd(name, args)
	if err != nil {
		return err
	}
	opts, err := presetOptions(c, v)
	if err != nil {
		return err
	}
	params := preset.Params{}
	for _, f := range preset.Find(name).Flags {
		if !v.set(f.Name) {
			continue
		}
		if f.Type == "repeat" {
			params[f.Name] = v.r(f.Name)
		} else {
			params[f.Name] = []string{v.s(f.Name)}
		}
	}
	var fields []string
	if v.set("fields") {
		fields = strings.Split(v.s("fields"), ",")
	}
	plan, err := preset.Build(name, params, fields)
	if err != nil {
		return withUsage(c, err)
	}
	count := v.b("count")
	if v.b("check") {
		return printCheck(plan, opts, count, stdout)
	}
	send, err := newSender(v)
	if err != nil {
		return err
	}
	if count {
		return plan.Count(send, stdout, stderr)
	}
	return plan.Run(send, opts, stdout, stderr)
}

// presetOptions checks the common flags and the combinations that contradict each other.
func presetOptions(c cmdSpec, v *flagVals) (preset.Options, error) {
	for _, f := range c.allFlags() {
		if (f.Type == "string" || f.Type == "csv") && v.set(f.Name) && strings.TrimSpace(v.s(f.Name)) == "" {
			return preset.Options{}, usageErr(c, dash(f.Name)+" needs a non-empty value")
		}
	}
	o := preset.Options{First: v.n("first"), All: v.b("all"), Format: v.s("format")}
	if o.First < 1 || o.First > preset.MaxAll {
		return o, usageErr(c, "--first must be from 1 to "+strconv.Itoa(preset.MaxAll))
	}
	known := false
	for _, f := range preset.Formats {
		known = known || f == o.Format
	}
	if !known {
		return o, usageErr(c, "--format must be one of "+strings.Join(preset.Formats, " "))
	}
	if o.All && v.set("first") {
		return o, usageErr(c, "--all and --first exclude each other")
	}
	if v.b("count") {
		for _, n := range []string{"all", "first", "fields", "format"} {
			if v.set(n) {
				return o, usageErr(c, "--count prints only the total; drop "+dash(n))
			}
		}
	}
	return o, nil
}

// withUsage gives a preset's usage error the synopsis of its command, like every other usage error.
func withUsage(c cmdSpec, err error) error {
	if e := wizerr.Of(err); e != nil && e.Code == wizerr.Usage {
		return wizerr.New(wizerr.Usage, e.Message+". usage: "+c.synopsis())
	}
	return err
}

// printCheck gates the query the command would send first and prints it with its variables.  Nothing is sent and no login is read.
func printCheck(p *preset.Plan, o preset.Options, count bool, stdout io.Writer) error {
	doc, vars, err := p.Request(o, count)
	if err != nil {
		return err
	}
	b, err := sanitize.Marshal(struct {
		Query     string          `json:"query"`
		Variables json.RawMessage `json:"variables"`
	}{doc, vars})
	if err != nil {
		return wizerr.New(wizerr.Internal, "internal error")
	}
	_, _ = stdout.Write(append(b, '\n'))
	return nil
}

// printQueryCheck is `query --check`: it gates the document the way a send would, and prints one line that names what it validated,
// the input form found (graphql, yaml or json), the operation and the variable names, followed by the gated document and the
// variables.  Nothing is sent and no login is read.
func printQueryCheck(doc string, vars json.RawMessage, op *string, form string, stdout io.Writer) error {
	_, res, err := gate.BuildRequestBody(doc, vars, op)
	if err != nil {
		return err
	}
	names := []string{}
	var m map[string]json.RawMessage
	if json.Unmarshal(vars, &m) == nil {
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
	}
	b, err := sanitize.Marshal(struct {
		Input         string          `json:"input"`
		Operation     string          `json:"operation,omitempty"`
		VariableNames []string        `json:"variable_names"`
		Query         string          `json:"query"`
		Variables     json.RawMessage `json:"variables"`
	}{form, res.OperationName, names, doc, vars})
	if err != nil {
		return wizerr.New(wizerr.Internal, "internal error")
	}
	_, _ = stdout.Write(append(b, '\n'))
	return nil
}

// newSender returns the gated transport as a preset.Sender.  Each page gets its own call deadline.
func newSender(v *flagVals) (preset.Sender, error) {
	a, err := auth.New(v.s("profile"))
	if err != nil {
		return nil, err
	}
	limiter, err := transport.NewFileLimiter(a.Profile())
	if err != nil {
		return nil, err
	}
	apiURL := v.s("api-url")
	tr := transport.New(a, func() (string, error) { return a.ResolveAPIURL(apiURL) }, limiter)
	return func(doc string, vars json.RawMessage) (json.RawMessage, error) {
		ctx, cancel := context.WithTimeout(context.Background(), config.CallDeadline)
		defer cancel()
		return tr.Gql(ctx, doc, vars, nil)
	}, nil
}
