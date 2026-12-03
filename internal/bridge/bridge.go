// Package bridge is the binary side of the Python bridge protocol (design 3.5, the control, protocol version 1).
//
// Every old call is its own `wiz-graph-client bridge <op>` process: a JSON request on stdin, a JSON envelope on stdout, an exit
// status from the stable code table, one human line on stderr.  All security controls run here, in the binary: the
// read-only gate, the host allowlist, tokens, retries, the rate limit.  No op takes or returns a token.
//
// Ops:
//
//	gql           stdin {"protocol":1,"api_url":str|null,"query":str,"variables":obj|null,"operation_name":str|null}
//	api-url       stdin {"protocol":1,"api_url":str|null}
//	ensure-login  no stdin data; runs the device login when a terminal is attached and no valid token is cached
//	version       handshake: protocol, version, revision, bridge_sha256
//	install       writes the embedded bridge.py (--dest <dir>), create-exclusive
//
// The api_url a bridge call passes is validated but never persisted.
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/HanselGray/wiz-graph-ql-client/internal/auth"
	"github.com/HanselGray/wiz-graph-ql-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-ql-client/internal/securefs"
	"github.com/HanselGray/wiz-graph-ql-client/internal/strictjson"
	"github.com/HanselGray/wiz-graph-ql-client/internal/transport"
	"github.com/HanselGray/wiz-graph-ql-client/internal/version"
	"github.com/HanselGray/wiz-graph-ql-client/python"
)

// Protocol is the bridge protocol version.
const Protocol = version.ProtocolVersion

// bridgeFile is the file name `bridge install` writes.
const bridgeFile = "bridge.py"

// GQLRequest is a decoded `bridge gql` request.
type GQLRequest struct {
	APIURL        *string
	Query         string
	Variables     json.RawMessage // nil, "null" or a JSON object
	OperationName *string
}

// APIURLRequest is a decoded `bridge api-url` request.
type APIURLRequest struct {
	APIURL *string
}

type rawRequest struct {
	Protocol      json.RawMessage `json:"protocol"`
	APIURL        *string         `json:"api_url"`
	Query         *string         `json:"query"`
	Variables     json.RawMessage `json:"variables"`
	OperationName *string         `json:"operation_name"`
}

func usage(msg string) *wizerr.Error {
	return wizerr.New(wizerr.Usage, "malformed bridge request: "+msg)
}

// decode is the strict request reader: size cap, valid UTF-8, no duplicate keys, bounded depth, no unknown keys, a
// protocol check.  This is the control fuzz target for the bridge decoder.
func decode(data []byte, allowed map[string]bool) (*rawRequest, error) {
	if len(data) > config.MaxRequestBytes {
		return nil, wizerr.New(wizerr.LimitExceeded, "bridge request larger than "+strconv.Itoa(config.MaxRequestBytes)+" bytes")
	}
	if err := strictjson.Validate(data, config.MaxVariablesDepth+1); err != nil {
		if errors.Is(err, strictjson.ErrDepth) {
			return nil, wizerr.New(wizerr.LimitExceeded, "bridge request nested deeper than allowed")
		}
		return nil, usage(err.Error())
	}
	tree, err := strictjson.Decode(data, config.MaxVariablesDepth+1)
	if err != nil {
		return nil, usage(err.Error())
	}
	obj, ok := tree.(map[string]any)
	if !ok {
		return nil, usage("the request must be a JSON object")
	}
	for k := range obj {
		if !allowed[k] {
			return nil, usage("unknown key " + sanitize.String(k, 40))
		}
	}
	var req rawRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, usage("a field has the wrong type")
	}
	// the protocol is a bare number: a string or any other type is malformed, a different number is a mismatch
	proto := strings.TrimSpace(string(req.Protocol))
	if proto != "" && proto != "1" && (proto[0] < '0' || proto[0] > '9') && proto[0] != '-' {
		return nil, usage("protocol must be a number")
	}
	if proto != strconv.Itoa(Protocol) {
		return nil, wizerr.New(wizerr.ProtocolMismatch, "bridge protocol "+sanitize.String(proto, 20)+
			" is not supported by this binary, which speaks "+strconv.Itoa(Protocol)).
			WithDetail("binary_protocol", Protocol).WithDetail("version", version.Version)
	}
	return &req, nil
}

var (
	gqlKeys    = map[string]bool{"protocol": true, "api_url": true, "query": true, "variables": true, "operation_name": true}
	apiURLKeys = map[string]bool{"protocol": true, "api_url": true}
)

// DecodeGQLRequest decodes and validates the stdin of `bridge gql`.
func DecodeGQLRequest(data []byte) (*GQLRequest, error) {
	req, err := decode(data, gqlKeys)
	if err != nil {
		return nil, err
	}
	if req.Query == nil {
		return nil, usage("query is required and must be a string")
	}
	if len(req.Variables) > 0 {
		s := string(bytes.TrimSpace(req.Variables))
		if s != "null" && s[0] != '{' {
			return nil, usage("variables must be an object or null")
		}
	}
	return &GQLRequest{APIURL: req.APIURL, Query: *req.Query, Variables: req.Variables, OperationName: req.OperationName}, nil
}

// DecodeAPIURLRequest decodes the stdin of `bridge api-url`.
func DecodeAPIURLRequest(data []byte) (*APIURLRequest, error) {
	req, err := decode(data, apiURLKeys)
	if err != nil {
		return nil, err
	}
	return &APIURLRequest{APIURL: req.APIURL}, nil
}

// Handler runs bridge ops.  The fields are filled by cmd/wiz-graph-client.
type Handler struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Interactive is true when a terminal is attached, so ensure-login may run the device login.
	Interactive bool
	// Deadline is the overall per-call deadline (default config.CallDeadline).
	Deadline time.Duration
}

// Run executes one op and returns the process exit status.  It writes the envelope to Stdout and, on failure, one
// sanitized human line to Stderr.
func (h *Handler) Run(op string, args []string) int {
	deadline := h.Deadline
	if deadline == 0 {
		deadline = config.CallDeadline
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()

	var err error
	switch op {
	case "gql":
		err = h.gql(ctx)
	case "api-url":
		err = h.apiURL()
	case "ensure-login":
		err = h.ensureLogin(ctx)
	case "version":
		err = h.version()
	case "install":
		err = h.install(args)
	default:
		err = wizerr.New(wizerr.Usage, "unknown bridge op: "+sanitize.String(op, 40))
	}
	if err != nil {
		return h.Fail(err)
	}
	return 0
}

// Fail writes the failure envelope and the stderr line for err and returns the exit status.
func (h *Handler) Fail(err error) int {
	e := wizerr.Of(err)
	if e == nil {
		e = wizerr.New(wizerr.Internal, "internal error")
	}
	msg := sanitize.String(e.Message, sanitize.BodyLimit)
	envelope := map[string]any{
		"protocol": Protocol,
		"ok":       false,
		"error":    map[string]any{"code": string(e.Code), "message": msg, "detail": detailOf(e)},
	}
	if out, merr := sanitize.Marshal(envelope); merr == nil {
		_, _ = h.Stdout.Write(append(out, '\n'))
	}
	// the stderr line is one line: LF, CR and every other control character are escaped
	_, _ = io.WriteString(h.Stderr, "wiz-graph-client: "+string(e.Code)+": "+sanitize.String(e.Message, sanitize.DefaultLimit)+"\n")
	return wizerr.ExitStatus(e.Code)
}

func detailOf(e *wizerr.Error) map[string]any {
	d := map[string]any{}
	for k, v := range e.Detail {
		d[k] = v
	}
	return d
}

func (h *Handler) write(envelope []byte) error {
	_, err := h.Stdout.Write(append(envelope, '\n'))
	if err != nil {
		return wizerr.New(wizerr.Internal, "cannot write the response")
	}
	return nil
}

func (h *Handler) gql(ctx context.Context) error {
	data, err := strictjson.ReadAll(h.Stdin, config.MaxRequestBytes)
	if err != nil {
		if errors.Is(err, strictjson.ErrTooLarge) {
			return wizerr.New(wizerr.LimitExceeded, "bridge request larger than "+strconv.Itoa(config.MaxRequestBytes)+" bytes")
		}
		return usage("cannot read stdin")
	}
	req, err := DecodeGQLRequest(data)
	if err != nil {
		return err
	}
	a, err := auth.New("")
	if err != nil {
		return err
	}
	limiter, err := transport.NewFileLimiter(a.Profile())
	if err != nil {
		return err
	}
	apiURL := func() (string, error) {
		if req.APIURL != nil {
			return config.ValidateAPIURL(*req.APIURL, false) // validated, never persisted
		}
		return a.ResolveAPIURL("")
	}
	result, err := transport.New(a, apiURL, limiter).Gql(ctx, req.Query, req.Variables, req.OperationName)
	if err != nil {
		return err
	}
	// the 64 MiB page cap applies to the ESCAPED data, which is what crosses the bridge.  ASCIIJSON turns each
	// non-ASCII code point into \uXXXX (up to 3x for 2-byte characters), so a page that passed the raw cap can be larger
	// than the bridge's stdout cap.  Refuse here, with the binary's own typed error, so the Python cap never trips first.
	escaped := sanitize.ASCIIJSON(result)
	if len(escaped) > config.MaxResponseBytes {
		return wizerr.New(wizerr.LimitExceeded, "response larger than "+strconv.Itoa(config.MaxResponseBytes)+" bytes once escaped for the bridge")
	}
	var buf bytes.Buffer
	buf.WriteString(`{"protocol":` + strconv.Itoa(Protocol) + `,"ok":true,"data":`)
	buf.Write(escaped)
	buf.WriteString("}")
	return h.write(buf.Bytes())
}

func (h *Handler) apiURL() error {
	data, err := strictjson.ReadAll(h.Stdin, config.MaxRequestBytes)
	if err != nil {
		return usage("cannot read stdin")
	}
	req, err := DecodeAPIURLRequest(data)
	if err != nil {
		return err
	}
	a, err := auth.New("")
	if err != nil {
		return err
	}
	explicit := ""
	if req.APIURL != nil {
		explicit = *req.APIURL
		if explicit == "" {
			return wizerr.New(wizerr.ConfigInvalid, "api_url rejected: empty, not ASCII text, or too long")
		}
	}
	u, err := a.ResolveAPIURL(explicit) // never persisted
	if err != nil {
		return err
	}
	out, merr := sanitize.Marshal(map[string]any{"protocol": Protocol, "ok": true, "api_url": u})
	if merr != nil {
		return wizerr.New(wizerr.Internal, "cannot encode the response")
	}
	return h.write(out)
}

func (h *Handler) ensureLogin(ctx context.Context) error {
	a, err := auth.New("")
	if err != nil {
		return err
	}
	if err := a.EnsureLogin(ctx, h.Interactive, h.Stderr); err != nil {
		return err
	}
	out, merr := sanitize.Marshal(map[string]any{"protocol": Protocol, "ok": true})
	if merr != nil {
		return wizerr.New(wizerr.Internal, "cannot encode the response")
	}
	return h.write(out)
}

func (h *Handler) version() error {
	info := version.Read()
	out, err := sanitize.Marshal(map[string]any{
		"protocol": Protocol, "ok": true, "version": info.Version, "revision": info.Revision,
		"bridge_sha256": python.BridgeSHA256(),
	})
	if err != nil {
		return wizerr.New(wizerr.Internal, "cannot encode the response")
	}
	return h.write(out)
}

// install writes the embedded bridge next to wrapper.py: create-exclusive, then rename (3.5).
func (h *Handler) install(args []string) error {
	dest := ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--dest" && i+1 < len(args):
			dest = args[i+1]
			i++
		default:
			return wizerr.New(wizerr.Usage, "usage: wiz-graph-client bridge install --dest <directory>")
		}
	}
	if dest == "" {
		return wizerr.New(wizerr.Usage, "usage: wiz-graph-client bridge install --dest <directory>")
	}
	d, err := securefs.OpenDir(dest, securefs.InstallDir, false)
	if err != nil {
		if wizerr.Of(err) == nil {
			return wizerr.New(wizerr.LocalFSRefused, "install directory cannot be opened: "+sanitize.String(dest, 120))
		}
		return err
	}
	defer d.Close()
	if err := d.CreateExclusive(bridgeFile, python.BridgeSource, 0o644, "bridge source"); err != nil {
		return err
	}
	out, merr := sanitize.Marshal(map[string]any{"protocol": Protocol, "ok": true, "installed": bridgeFile,
		"bridge_sha256": python.BridgeSHA256()})
	if merr != nil {
		return wizerr.New(wizerr.Internal, "cannot encode the response")
	}
	return h.write(out)
}
