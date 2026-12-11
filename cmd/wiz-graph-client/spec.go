// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"io"
	"strconv"
	"strings"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/preset"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
)

// The command table is the single source for flag parsing, the text help and the JSON help, so the three cannot drift apart.

// flagSpec describes one flag.  Type is string, bool, int, csv (one flag, comma-separated values) or repeat (the flag may be given
// more than once).
type flagSpec struct {
	Name     string
	Type     string
	Meta     string // the value placeholder in the text help
	Default  string
	Enum     []string
	Required bool
	Desc     string
}

// fieldSpec describes one selectable output field of a preset command.
type fieldSpec struct {
	Name    string
	Default bool
	Desc    string
}

// cmdSpec describes one command.
type cmdSpec struct {
	Name    string
	Summary string
	Args    string // a positional operand, such as "<gql|api-url|ensure-login|version>"
	Groups  []string
	Flags   []flagSpec
	Fields  []fieldSpec
}

var netFlags = []flagSpec{
	{Name: "profile", Type: "string", Meta: "name", Desc: "token profile; default is WIZ_PROFILE or the default profile"},
	{Name: "api-url", Type: "string", Meta: "url", Desc: "GraphQL endpoint, https://api.<dc>.app.wiz.io/graphql; default is the stored one"},
}

var flagGroups = map[string][]flagSpec{"net": netFlags, "preset": presetFlagSpecs(preset.CommonFlags)}

// commands is the base table with the preset commands inserted after query.
var commands = withPresets(baseCommands)

var baseCommands = []cmdSpec{
	{Name: "login", Summary: "sign in with the device-code flow in a browser",
		Flags: []flagSpec{
			{Name: "profile", Type: "string", Meta: "name", Desc: "token profile to create"},
			{Name: "api-url", Type: "string", Meta: "url", Desc: "GraphQL endpoint to store"},
		}},
	{Name: "init", Summary: "set the workspace root; input files must sit under <root>/reports/",
		Flags: []flagSpec{{Name: "workspace", Type: "string", Meta: "abs-path", Required: true, Desc: "absolute path of the workspace root"}}},
	{Name: "query", Summary: "send one read-only GraphQL query and print the result",
		Groups: []string{"net"},
		Flags: []flagSpec{
			{Name: "f", Type: "string", Meta: "file|-", Required: true, Desc: "query file under <workspace>/reports/, or - for stdin: GraphQL, or a YAML or JSON spec with query, variables, operation"},
			{Name: "vars", Type: "string", Meta: "file|-", Desc: "variables file, a JSON object"},
			{Name: "op", Type: "string", Meta: "name", Desc: "operation name; must match the document"},
			{Name: "compact", Type: "bool", Desc: "print one-line JSON instead of indented JSON"},
			{Name: "check", Type: "bool", Desc: "validate the file and gate the query, print one line saying what was checked, send nothing; needs no login"},
		}},
	{Name: "bridge", Summary: "JSON on stdin and stdout for wrapper programs", Args: "<gql|api-url|ensure-login|version>"},
	{Name: "version", Summary: "print the build identity"},
	{Name: "help", Summary: "print help; 'help <command>' lists flags, --json prints the machine-readable form",
		Args: "[command]", Flags: []flagSpec{{Name: "json", Type: "bool", Desc: "print the JSON help document"}}},
}

// presetFlagSpecs turns the flags a preset declares into command-table flags.
func presetFlagSpecs(fs []preset.Flag) []flagSpec {
	out := make([]flagSpec, len(fs))
	for i, f := range fs {
		out[i] = flagSpec{Name: f.Name, Type: f.Type, Meta: f.Meta, Default: f.Default, Enum: f.Enum, Required: f.Required, Desc: f.Desc}
	}
	return out
}

// withPresets inserts one command per preset after query.  The presets own their flags and field catalogs, so help, JSON help and
// the parser see exactly what the query builder validates.
func withPresets(base []cmdSpec) []cmdSpec {
	var out []cmdSpec
	for _, c := range base {
		out = append(out, c)
		if c.Name != "query" {
			continue
		}
		for _, d := range preset.All() {
			pc := cmdSpec{Name: d.Name, Summary: d.Summary, Groups: []string{"net", "preset"}, Flags: presetFlagSpecs(d.Flags)}
			for _, f := range d.Fields {
				pc.Fields = append(pc.Fields, fieldSpec{Name: f.Name, Default: f.Default, Desc: f.Desc})
			}
			out = append(out, pc)
		}
	}
	return out
}

func findCmd(name string) (cmdSpec, bool) {
	for _, c := range commands {
		if c.Name == name {
			return c, true
		}
	}
	return cmdSpec{}, false
}

// allFlags is the command's own flags followed by the shared groups it uses.
func (c cmdSpec) allFlags() []flagSpec {
	out := append([]flagSpec(nil), c.Flags...)
	for _, g := range c.Groups {
		out = append(out, flagGroups[g]...)
	}
	return out
}

// synopsis is the one-line usage of a command: the operand and the required flags, then [flags] when others exist.
func (c cmdSpec) synopsis() string {
	parts := []string{"wiz-graph-client", c.Name}
	if c.Args != "" {
		parts = append(parts, c.Args)
	}
	optional := false
	for _, f := range c.allFlags() {
		if f.Required {
			parts = append(parts, flagUse(f))
		} else {
			optional = true
		}
	}
	if optional {
		parts = append(parts, "[flags]")
	}
	return strings.Join(parts, " ")
}

// dash is the flag as written: -f for a one-letter name, --name otherwise.
func dash(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

func flagUse(f flagSpec) string {
	if f.Type == "bool" {
		return dash(f.Name)
	}
	meta := f.Meta
	if meta == "" {
		meta = f.Type
	}
	return dash(f.Name) + " <" + meta + ">"
}

// flagVals holds the parsed values of one command.
type flagVals struct {
	str  map[string]*string
	bl   map[string]*bool
	num  map[string]*int
	rep  map[string][]string
	seen map[string]bool
	args []string // positional operands
}

func (v *flagVals) s(name string) string { return *v.str[name] }
func (v *flagVals) b(name string) bool   { return *v.bl[name] }
func (v *flagVals) n(name string) int    { return *v.num[name] }
func (v *flagVals) r(name string) []string {
	return v.rep[name]
}

// set reports whether the flag was given on the command line.
func (v *flagVals) set(name string) bool { return v.seen[name] }

// newFlagSet builds the FlagSet of a command from its table entry.
func newFlagSet(c cmdSpec) (*flag.FlagSet, *flagVals) {
	fs := flag.NewFlagSet(c.Name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	v := &flagVals{str: map[string]*string{}, bl: map[string]*bool{}, num: map[string]*int{}, rep: map[string][]string{}, seen: map[string]bool{}}
	for _, f := range c.allFlags() {
		switch f.Type {
		case "bool":
			v.bl[f.Name] = fs.Bool(f.Name, f.Default == "true", f.Desc)
		case "int":
			d, _ := strconv.Atoi(f.Default)
			v.num[f.Name] = fs.Int(f.Name, d, f.Desc)
		case "repeat":
			name := f.Name
			fs.Func(name, f.Desc, func(s string) error { v.rep[name] = append(v.rep[name], s); return nil })
		default:
			v.str[f.Name] = fs.String(f.Name, f.Default, f.Desc)
		}
	}
	return fs, v
}

// parseFlags parses args for c.  It returns errHelp when -h or --help was given.  Every other failure is a one-line USAGE error that
// names the problem and the correct usage.
func parseFlags(c cmdSpec, args []string) (*flagVals, error) {
	fs, v := newFlagSet(c)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil, errHelp
		}
		return nil, usageErr(c, flagProblem(c, err.Error()))
	}
	if fs.NArg() > 0 && c.Args == "" {
		return nil, usageErr(c, "unexpected argument "+sanitize.String(fs.Arg(0), 60)+"; every option is a --flag")
	}
	fs.Visit(func(f *flag.Flag) { v.seen[f.Name] = true })
	v.args = fs.Args()
	return v, nil
}

// flagProblem turns the flag package's wording into a sentence that says what to change.
func flagProblem(c cmdSpec, msg string) string {
	const undefined = "flag provided but not defined: "
	const needs = "flag needs an argument: "
	switch {
	case strings.HasPrefix(msg, undefined):
		name := strings.TrimLeft(strings.TrimPrefix(msg, undefined), "-")
		var valid []string
		for _, f := range c.allFlags() {
			valid = append(valid, dash(f.Name))
		}
		return "unknown flag " + dash(sanitize.String(name, 40)) + "; valid flags: " + strings.Join(valid, " ")
	case strings.HasPrefix(msg, needs):
		return "flag " + dash(strings.TrimLeft(strings.TrimPrefix(msg, needs), "-")) + " needs a value"
	}
	return "bad flag value: " + sanitize.String(msg, 100)
}

// usageErr is a USAGE error whose text carries the correct usage, so the caller never has to read the help again.
func usageErr(c cmdSpec, problem string) error {
	return wizerr.New(wizerr.Usage, c.Name+": "+problem+". usage: "+c.synopsis())
}
