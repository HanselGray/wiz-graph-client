# wiz-graph-client

wiz-graph-client is a command-line client for the Wiz GraphQL API. It is a single static Go binary that signs in with the Wiz device-code flow, sends read-only queries, and prints the result as JSON. It refuses every document that is not a single query. It is a personal project by a Wiz user and is not affiliated with or endorsed by Wiz.

## Install and build

You need Go 1.27.5 or later, and `make`. With the default `GOTOOLCHAIN=auto`, the `go` command downloads the toolchain named in `go.mod` from `proxy.golang.org` and checks it against `sum.golang.org`.

```sh
git clone https://github.com/HanselGray/wiz-graph-client.git
cd wiz-graph-client
make build        # writes bin/wiz-graph-client
make test         # offline, uses fake servers on loopback
```

`make build` runs `make verify` first. That target checks the module checksums, the module allowlist, the repository tree and the build environment, and refuses to continue if any of them fails. See the verification section below.

## Usage

| Command | What it does |
|---|---|
| `wiz-graph-client login [--profile p] [--api-url url]` | Starts the device-code login in your browser. It is the only command that stores an API endpoint. |
| `wiz-graph-client query -f <file\|-> [--vars file] [--op name] [--compact] [--check] [--profile p] [--api-url url]` | Sends one read-only query and prints the JSON result. `--compact` prints one line. `--check` validates the file and the gate and sends nothing. |
| `wiz-graph-client init --workspace <absolute path>` | Sets the workspace root once. Query and variable files must sit under `<workspace>/reports/`. |
| `wiz-graph-client bridge <gql\|api-url\|ensure-login\|version>` | Machine interface for wrapper programs. It reads one JSON request on stdin and writes one JSON envelope on stdout. |
| `wiz-graph-client version` | Prints the version, the VCS revision, the Go version and the module list. |
| `wiz-graph-client help [command] [--json]` | Prints help. `-h` and `--help` work after any command. |

A first session looks like this.

```sh
wiz-graph-client init --workspace "$HOME/wiz"
wiz-graph-client login --api-url https://api.us17.app.wiz.io/graphql
echo '{ projects(first: 5) { nodes { name } } }' > "$HOME/wiz/reports/projects.graphql"
wiz-graph-client query -f "$HOME/wiz/reports/projects.graphql"
```

The client reads these environment variables, and none of them holds a credential.

| Variable | Effect |
|---|---|
| `WIZ_TOKEN_CACHE` | Moves the state directory, which is `~/.wiz` by default. |
| `WIZ_PROFILE` | Selects a profile. The default profile uses `tokens.json` and a named profile uses `tokens-<profile>.json`. |
| `WIZ_API_URL` | Sets the GraphQL endpoint. |
| `WIZ_RATE_LIMIT_RPS` | Requests per second across all processes. The default is 2 and 0 turns the limiter off. |

Go also reads `HOME`, and by default it honours the standard network variables `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` and `SSL_CERT_DIR`.

### Proxy, CA bundle and strict mode

By default the client behaves like any Go command line tool and follows those variables. Three optional keys in `~/.wiz/config.json` (the file `init` writes, mode 0600; `init` keeps them) change that.

```json
{"version": 1, "proxy_url": "http://proxy.example.net:3128", "ca_file": "/etc/ssl/corp-ca.pem", "strict_network": true}
```

* `proxy_url` pins the proxy and wins over `HTTPS_PROXY`. It is `http://` or `https://` with a host and an optional port, and no credentials.
* `ca_file` is a PEM bundle that is added to the trust roots. It must be owned by root or by you and writable by nobody else.
* A bad value stops the request instead of falling back to a direct connection. TLS verification stays on.
* `strict_network: true` takes the proxy and the CA only from `config.json`. The client then refuses to start while `HTTPS_PROXY`, `https_proxy`, `SSL_CERT_FILE` or `SSL_CERT_DIR` is set to anything the file does not repeat, and `SSL_CERT_DIR` is always refused. Use it when you run the binary under an agent or a wrapper that you do not fully trust with the environment: a process that controls `HTTPS_PROXY` plus `SSL_CERT_FILE` can read the bearer and refresh tokens. The key is read only from `config.json`, because a flag or a variable would be set by the party it guards against.

### Query files in KYAML, YAML or JSON

`query -f` takes GraphQL text, or a spec file that carries the query. A spec has three keys: `query`, a string or a list of strings that are joined with line feeds; `variables`, a mapping; and `operation`, a name. Paging, output and every other option stay command-line flags.

The file is a spec when, after blank lines and comments, it starts with a `---` line or with a mapping whose first key is `query`, `variables` or `operation`, with or without braces. Everything else is GraphQL. A GraphQL shorthand query such as `{ query: projects { id } }`, where `query` is an alias, stays GraphQL, because inside braces the colon must be followed by something that cannot start a GraphQL name. In a spec, write the first key as `query` and quote its value.

Agents should write specs in KYAML, the always-flow style that Kubernetes 1.34 uses: one mapping in braces, double-quoted strings, trailing commas. Double quotes avoid YAML's implicit typing, where `no` or `on` can turn into a boolean in some readers.

```yaml
{
  query: [
    "query Issues($first: Int, $severity: [Severity!]) {",
    "  issuesV2(first: $first, filterBy: { severity: $severity }) { totalCount nodes { id } }",
    "}",
  ],
  variables: { first: 5, severity: ["CRITICAL"], },
  operation: "Issues",
}
```

Block YAML and JSON work too:

```yaml
query: |
  query Issues($first: Int) { issuesV2(first: $first) { totalCount } }
variables:
  first: 5
```

A file that is valid JSON is read by the strict JSON reader, which keeps strings and numbers exactly as written. Any other YAML goes through `go.yaml.in/yaml/v3` into a node tree, which `internal/yamlspec` walks itself. Both refuse a second document, anchors, aliases, `<<` merge keys, tags outside the core schema and the bare `!` tag, keys that are not strings, duplicate keys, nesting over 20 levels (16 inside `variables`) and files over 256 KiB. YAML scalars are typed with the YAML 1.2 core-schema patterns, so `no` and `on` stay strings. Integers are decimal, `0o` octal or `0x` hex and must fit int64, and NaN and infinity are refused. Text that looks like a number but is not one in the core schema, or does not fit (`0123`, `1_000`, `0b101`, `0X1F`, `-0x1f`, `1e999`), is refused with a hint to quote it, because other readers give it another value. A file that starts with a `%` directive, a tag, an anchor or UTF-16 text is not detected as a spec; it is read as GraphQL and the gate refuses it. A refusal is one line with the file name, the line and column when the reader gives them, the top-level field and the problem. It never repeats text from the file:

```text
wiz-graph-client: USAGE: query: spec.yaml:5:5: variables: duplicate key; keep one
wiz-graph-client: USAGE: query: spec.yaml:2:1: unknown field (valid: query, variables, operation); did you mean "variables"?
```

Setting variables in the file and with `--vars`, or the operation in the file and with `--op`, is a usage error; the two are never merged. `query --check -f <file>` works on every form, needs no login and opens no connection. It prints one JSON line that names the form it found (`graphql`, `yaml` or `json`), the operation and the variable names, followed by the gated query and the variables.

### Help for agents

`wiz-graph-client help` prints the overview, about 1.1 KB, one line per command. `help <command>` prints one line per flag of that command. `help --json` (or `<command> --help --json`) prints one JSON line with every command, flag, type, default, input format, exit code and environment variable, so a program can load it once. The text help, the JSON help and the flag parser are built from the same table in `cmd/wiz-graph-client/spec.go`, so they cannot disagree.

### Preset list commands

Seven commands list common Wiz objects without a query file: `issues`, `vulns`, `accounts`, `projects`, `clusters`, `resource` and `graph-search`. Each one builds a fixed read-only query, sends every filter value as a GraphQL variable, and prints compact JSON. Every query still passes the read-only gate.

```sh
wiz-graph-client issues --severity critical,high --first 20
wiz-graph-client vulns --cve CVE-2024-3094 --has-fix true --format tsv
wiz-graph-client accounts --cloud aws --fields externalId,name,linkedProjects.name
wiz-graph-client projects --search platform --count
wiz-graph-client clusters --cloud azure --format jsonl
wiz-graph-client resource --type virtual_machine --name web --first 10
wiz-graph-client graph-search --type virtual_machine --where openToAllInternet:EQUALS:true --count
```

These flags work on every preset.

| Flag | Effect |
|---|---|
| `--first N` | Returns N records, 50 by default. Pages of at most 500 are fetched until N is reached. |
| `--all` | Returns every record, but stops at 100,000, says so on stderr and sets `"more":true`. It excludes `--first`. |
| `--fields a,b` | Selects fields. Each name is checked against the command's field catalog, and `help <command>` lists them. The defaults are a small set. |
| `--format` | `json` prints `{"total":N,"nodes":[...],"returned":M,"more":false}` page by page. `jsonl` prints one record per line and `tsv` prints a header row and one row per record. |
| `--count` | Prints only the total, as a bare integer. |
| `--check` | Builds and gates the query, prints it with its variables as JSON, and sends nothing. It needs no login. |

`issues` and `vulns` return issues and findings with the status `OPEN` or `IN_PROGRESS` unless you pass `--status`, and `--status any` sends no status filter. A bad enum value fails locally with one line that lists the valid values. Paging stops early if Wiz sends a cursor it has already sent. For `graph-search`, Wiz caps `totalCount` at 10,000, and the output then carries `"capped":true`.

### Errors

A failure prints one line on stderr and sets an exit status from a fixed table:

```text
wiz-graph-client: <CODE>: <message> [<Wiz response body on the same line>] [Fix: <what to change>]
```

The message of a usage error names the flag at fault and the correct usage, so the caller does not need to read the help again. Examples of the status are 2 for a usage error, 3 for a refused document, 4 for missing authentication, 10 for invalid configuration and 70 for an internal error. `help --json` lists every status with its fix. The table is in `internal/errors/errors.go`.

## Security properties

The gate is the part to read first. Everything else exists to keep a token and a query from going anywhere the gate did not approve.

* The read-only gate parses each document with `gqlparser` and checks the parse tree. It rejects any document that contains a mutation or a subscription, a second operation, or an `operationName` that selects a different operation. It never decides from a substring search. It also refuses a few constructs where `gqlparser` reads more leniently than the GraphQL specification, for example a number directly followed by a name.
* The gate caps documents at 256 KiB, 32 levels of nesting and 50,000 tokens. It serializes each accepted document once, and the bytes that were checked are the bytes that go on the wire.
* No flag, option or environment variable accepts a token. The client reads and writes tokens only in the cache file.
* Only one network package exists. It sends HTTPS POST requests to `auth.app.wiz.io` and to `api.<data-centre>.app.wiz.io` with the path `/graphql`; no other name under `app.wiz.io` receives a token. It checks the URL again at the point of sending, so no caller can bypass the allowlist.
* The HTTP client never follows a redirect. A 3xx response becomes a typed error and no second request goes out.
* TLS verification stays on, with TLS 1.2 as the minimum and the system trust store. The client does not read `~/.netrc`. By default the proxy and CA bundle follow the environment. With `"strict_network": true` in the private `config.json` they come only from that file, and `HTTPS_PROXY`, `SSL_CERT_FILE` and `SSL_CERT_DIR` in the environment are refused unless it repeats them.
* The token cache, the lock files and the rate-limit state live in a directory created with mode 0700, and each file is created with mode 0600. The client opens them with `O_NOFOLLOW`, checks the owner and mode on the open descriptor, and replaces the cache atomically. A cache file that is a symlink, belongs to another user or is group-writable is refused.
* Refresh is serialized with an in-process mutex and with `flock`, so two processes never spend the same rotating refresh token. After it takes the lock, the client reads the cache again.
* Query and variable files are opened through an `os.Root` pinned on `<workspace>/reports/`. A symlink that leads outside that directory, or into the state directory, is refused. So is a file with a second hard link, which is how a link to the token cache would look. Swapping the directory for a symlink while a read runs cannot redirect it.
* The JSON reader rejects duplicate keys, trailing data, invalid UTF-8 and excessive nesting. Output is ASCII-escaped, so a control character in a Wiz response never reaches your terminal.
* Every external string in an error message is sanitized and length-capped. Tokens are never printed, logged or placed in an error: the credentials the process sends, and anything shaped like a JWT, are replaced by `[redacted]` if a peer echoes them back. Invisible code points are escaped, and in `--format tsv` a cell that starts with `=`, `+`, `-`, `@` or `"` has that character escaped, so a hostile name cannot hide the records after it.
* At start-up the binary refuses to run if `GODEBUG` or `GOTRACEBACK` is set. It also turns core dumps off and recovers every panic into one `INTERNAL` line without a stack trace. A fatal runtime error such as a stack overflow still prints the runtime's own dump, and `internal/transport/fault_test.go` checks that no token appears in it.
* Bounds on a hostile server: `query` refuses a response larger than 64 MiB once escaped, and an indented output larger than 128 MiB (nested arrays indent far beyond their size; `--compact` is not affected). The preset commands read at most the page size plus a few nodes, stop after three empty pages in a row or a cursor over 4 KiB, take at most the pages a well-behaved server needs plus 50, and stop at 512 MiB of output or 30 minutes, each with a `NOTE` and exit status 0. A write that fails ends the command with status 12. The login link must be an https link to `app.wiz.io` or a name under it, or it is refused. The rate limiter returns the slot of a cancelled caller, refuses a backlog of more than two minutes, and `WIZ_RATE_LIMIT_RPS` must be 0 or at least one request per 300 seconds.
* The binary starts no goroutines, runs no subprocesses, and links nothing outside the Go standard library except the `gqlparser` parser packages.

Repository tests enforce several of these properties. They scan the source for banned constructs, check the compiled dependency set, and run canary tokens through the whole binary to prove that none reaches stdout, stderr or any file other than the cache.

## Bridge interface

`wiz-graph-client bridge <op>` lets a script in any language use the binary without handling tokens. Each call is its own process. The request is JSON on stdin, the response is a JSON envelope on stdout, and the exit status comes from the same table as the other commands.

| Op | Request | Response |
|---|---|---|
| `gql` | `{"protocol":1,"query":"...","variables":null,"operation_name":null}` | `{"protocol":1,"ok":true,"data":{...}}` |
| `api-url` | `{"protocol":1,"api_url":null}` | `{"protocol":1,"ok":true,"api_url":"https://..."}` |
| `ensure-login` | none | Starts the device login only when stdin and stderr are terminals. Otherwise it fails with `AUTH_REQUIRED`. |
| `version` | none | `{"protocol":1,"ok":true,"version":"...","revision":"..."}` |

`gql` always uses the API URL stored by `login` for the profile (or `WIZ_API_URL`). A `gql` request that carries an `api_url` key, even `null`, is refused with a `USAGE` error. The `api-url` op validates an `api_url` but never stores it. Use `login --api-url` to store one.

## Verification

```sh
make verify      # go mod verify, module allowlist, tree check, toolchain minimum, environment guard
make test        # go test ./...
make fuzz        # fuzzes the gate, the strict JSON reader and the bridge decoder
make static      # go vet, staticcheck, gosec and govulncheck
make hash        # hash over the files listed in SECURITY-CRITICAL.txt
```

`make verify` fails when the build environment could swap code without changing `go.mod` or `go.sum`. Examples are a `go.work` file, a `vendor/` directory, `GOFLAGS=-mod=mod`, `GOFLAGS=-overlay`, a changed `GOROOT`, `GOTOOLCHAIN=local`, a disabled checksum database and any `GOPRIVATE` setting. The Makefile pins `GOPROXY=https://proxy.golang.org`, `GOWORK=off` and `GOFLAGS=-mod=readonly`.

The module graph holds one runtime dependency, `github.com/vektah/gqlparser/v2`, from which the client uses only the `ast`, `gqlerror`, `lexer` and `parser` packages. `tools/repocheck` compares every `go.sum` line with a table of known hashes and rejects any other module, including look-alike paths.

`SECURITY-CRITICAL.txt` lists the files that carry or enforce the properties above, including their tests, fixtures and fuzz corpora. `make hash` prints one sha256 over them, and a test fails when a source file under `cmd/`, `internal/` or `tools/` is missing from the list.

`make static` fetches its tools with `go run <tool>@<version>`. The Makefile pins the versions, and `go.mod` does not list them.

The semgrep rules in `semgrep/` run with `semgrep scan --config semgrep/wiz-graph-client-rules.yaml cmd internal tools`. `scripts/semgrep-selftest.sh` proves that each rule fires on the bad-code fixtures under `semgrep/testdata/`.

The gate also has a differential test against `graphql-core`. `go test ./internal/gate -run TestDumpDifferentialCorpus` writes a corpus when `WIZ_DIFF_OUT` is set, and `scripts/differential-gate.py` compares the verdicts. Run `scripts/oracle-install.sh <venv directory>` first. It installs `graphql-core` with `uv` into a new virtual environment, using the hash pinned in `tools/oracle/requirements.txt`.

## Reproducible release

`make release` builds the binary in a container so that the same commit gives the same bytes on every machine. It needs Docker and a clean working tree.

1. `scripts/release.sh` clones `HEAD` into a temporary directory. The build never sees your working tree, your caches or a `go.work` file above it.
2. It starts the Chainguard Go image named by digest in `security/release-image.txt`. The container gets the clone read-only, an empty tmpfs for `HOME`, `GOPATH`, `GOMODCACHE` and `GOCACHE`, a fresh output directory, your uid instead of root, a read-only root file system, no capabilities and no new privileges.
3. Inside the container, `scripts/release-inner.sh` downloads the modules from `proxy.golang.org` with the checksum database on, runs `make verify`, and builds with `-trimpath`, `-buildvcs=true`, `CGO_ENABLED=0` and an explicit `GOAMD64=v1`. It refuses a binary whose build information says `vcs.modified=true`.
4. The script writes the binary to `bin/release/` and a record to `security/release-manifest.txt`. The record holds the image digest, the Go version, the commit, the critical-files hash, the hash of `go.sum`, the exact `go build` line and the sha256 of the binary. It contains no time, host name or user name.

`make release-verify` rebuilds the commit named in the manifest in a new container and requires an identical manifest and binary. `make release-check` runs offline and checks that the manifest agrees with the image pin and with the current critical-files hash. `make install` copies the released binary to `~/.wiz/bin/wiz-graph-client`. It refuses to install a file whose sha256 differs from the manifest.

The pinned image is `cgr.dev/chainguard/go:latest-dev`, taken by digest. The `-dev` variant is used because it contains `bash`, `git` and `make`. Chainguard signs its images with Sigstore. To check the pin, run `cosign verify --certificate-oidc-issuer https://issuer.enforce.dev --certificate-identity-regexp 'https://issuer.enforce.dev/.+' <image from security/release-image.txt>`. To move the pin to a newer digest, edit `security/release-image.txt`. Its Go version must equal the `toolchain` line in `go.mod`.

## Layout

```text
cmd/wiz-graph-client/     entry point, the only place where an error code becomes an exit status
internal/errors/          one error type, stable codes, exit-status table
internal/sanitize/        control-character escaping and ASCII JSON
internal/strictjson/      strict JSON reader
internal/securefs/        private file handling, input files under the workspace root
internal/config/          profiles, host allowlist, token character sets, start-up hardening, workspace root
internal/netio/           the only code that touches the network
internal/auth/            device flow, token cache, refresh
internal/gate/            the read-only gate
internal/transport/       retries, 429 handling, gateway detection, cross-process rate limit
internal/bridge/          the bridge interface
internal/preset/          preset list queries, field catalogs, paging and output formats
internal/version/         build identity
internal/repocheck/       module allowlist, hash and release checks (not linked into the binary)
internal/testutil/        fake Wiz server and CONNECT proxy for tests (not linked into the binary)
tools/repocheck/          command-line front end of internal/repocheck
tools/oracle/             pin for the differential test's graphql-core
scripts/                  guard, release, semgrep and differential scripts, and their self-tests
semgrep/                  repository rules and bad-code fixtures
security/                 release image pin and release manifest
testdata/                 gate cases, URL table, gateway cases, error messages
docs/                     dependency inventory
```

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
