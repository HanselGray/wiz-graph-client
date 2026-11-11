package gate

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

// Differential corpus dump.  Skipped unless WIZ_DIFF_OUT names an output file.  It writes one JSON object per line:
//
//	{"doc_b64": "...", "go": "accept"|"refuse", "src": "table|old|fuzz|generated"}
//
// for the ported table, the old caller documents, every file of a Go fuzz corpus directory (WIZ_DIFF_FUZZ_CORPUS),
// and WIZ_DIFF_N generated documents (grammar-built valid queries, mutated).  scripts/differential-gate.py then runs the
// same documents through the the baseline gate (and graphql-core when installed) and compares the verdicts.

var (
	names  = []string{"a", "b", "id", "name", "node", "nodes", "edges", "totalCount", "pageInfo", "hasNextPage", "mutation", "query", "subscription", "fragment", "on", "type", "__typename", "_x1"}
	atoms  = []string{"query", "mutation", "subscription", "fragment", "on", "{", "}", "(", ")", "[", "]", "...", "#", "\n", "\r", "\"", "\"\"\"", "\\", "$", "@", ":", "=", "!", ",", " ", "\t", "\ufeff", "\u2028", "é", "\x00", "\x7f", "&", "|", "extend", "schema", "type", "directive", "input", "enum", "union", "scalar", "interface", "implements"}
	values = []string{"1", "-2", "3.5", "1e3", `"s"`, `"é"`, `"""b"""`, "true", "null", "ENUM", "$v", "[1, 2]", "{a: 1, b: [true]}"}
)

func pick(r *rand.Rand, s []string) string { return s[r.Intn(len(s))] }

func genSelection(r *rand.Rand, depth int) string {
	var b strings.Builder
	n := 1 + r.Intn(3)
	for i := 0; i < n; i++ {
		switch r.Intn(7) {
		case 0:
			b.WriteString("... on " + pick(r, names) + " { " + genSelection(r, depth+1) + " } ")
		case 1:
			b.WriteString("..." + pick(r, names) + " ")
		case 2:
			b.WriteString(pick(r, names) + ": ")
			fallthrough
		default:
			b.WriteString(pick(r, names))
			if r.Intn(3) == 0 {
				b.WriteString("(" + pick(r, names) + ": " + pick(r, values) + ", " + pick(r, names) + ": " + pick(r, values) + ")")
			}
			if r.Intn(5) == 0 {
				b.WriteString(" @" + pick(r, names) + "(if: true)")
			}
			if depth < 4 && r.Intn(3) == 0 {
				b.WriteString(" { " + genSelection(r, depth+1) + " }")
			}
			b.WriteString(pick(r, []string{" ", ", ", "\n", " # c\n"}))
		}
	}
	return b.String()
}

func genDoc(r *rand.Rand) string {
	var parts []string
	ops := 1
	if r.Intn(8) == 0 {
		ops = 2 + r.Intn(2)
	}
	for i := 0; i < ops; i++ {
		kw := "query"
		if r.Intn(6) == 0 {
			kw = pick(r, []string{"mutation", "subscription", "Query", "queryX"})
		}
		switch r.Intn(3) {
		case 0:
			parts = append(parts, "{ "+genSelection(r, 0)+"}")
		case 1:
			parts = append(parts, kw+" "+pick(r, names)+" { "+genSelection(r, 0)+"}")
		default:
			parts = append(parts, kw+" "+pick(r, names)+"($v: Int = 1, $w: [String!]) @d { "+genSelection(r, 0)+"}")
		}
	}
	for i := 0; i < r.Intn(3); i++ {
		parts = append(parts, "fragment "+pick(r, names)+" on "+pick(r, names)+" { "+genSelection(r, 1)+"}")
	}
	r.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	return strings.Join(parts, pick(r, []string{" ", "\n", ", ", " # x\n"}))
}

func mutate(r *rand.Rand, s string) string {
	b := []byte(s)
	for k := r.Intn(4); k > 0; k-- {
		switch r.Intn(5) {
		case 0:
			at := r.Intn(len(b) + 1)
			b = append(b[:at], append([]byte(pick(r, atoms)), b[at:]...)...)
		case 1:
			if len(b) > 0 {
				at := r.Intn(len(b))
				b = append(b[:at], b[at+r.Intn(min(6, len(b)-at)+1):]...)
			}
		case 2:
			if len(b) > 0 {
				b[r.Intn(len(b))] ^= byte(1 << uint(r.Intn(8)))
			}
		case 3:
			at := r.Intn(len(b) + 1)
			b = append(b[:at], append([]byte(pick(r, values)), b[at:]...)...)
		case 4:
			b = []byte(strings.Replace(string(b), pick(r, names), pick(r, atoms), 1))
		}
	}
	return string(b)
}

func readFuzzCorpus(t *testing.T, dir string) []string {
	var out []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Logf("no fuzz corpus at %s: %v", dir, err)
		return nil
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		if len(lines) < 2 || lines[0] != "go test fuzz v1" {
			continue
		}
		v := strings.TrimSpace(lines[1])
		if !strings.HasPrefix(v, "string(") || !strings.HasSuffix(v, ")") {
			continue
		}
		if s, err := strconv.Unquote(v[len("string(") : len(v)-1]); err == nil {
			out = append(out, s)
		}
	}
	return out
}

func TestDumpDifferentialCorpus(t *testing.T) {
	outPath := os.Getenv("WIZ_DIFF_OUT")
	if outPath == "" {
		t.Skip("set WIZ_DIFF_OUT (and optionally WIZ_DIFF_N, WIZ_DIFF_FUZZ_CORPUS) to dump the differential corpus")
	}
	n, _ := strconv.Atoi(os.Getenv("WIZ_DIFF_N"))
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // append-only: never overwrite
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	defer w.Flush()
	count := map[string]int{}
	emit := func(src, doc string) {
		verdict := "refuse"
		if _, err := Check(doc, nil); err == nil {
			verdict = "accept"
		}
		rec, _ := json.Marshal(map[string]string{"doc_b64": base64.StdEncoding.EncodeToString([]byte(doc)), "go": verdict, "src": src})
		_, _ = w.Write(append(rec, '\n'))
		count[src+"/"+verdict]++
	}
	var seeds []string
	for _, c := range testutil.GateCases(t) {
		emit("table", c.Doc)
		if len(c.Doc) < 4000 {
			seeds = append(seeds, c.Doc)
		}
	}
	var old struct {
		Documents []struct{ Text string }
	}
	_ = json.Unmarshal(testutil.ReadTestdata(t, "old/caller-documents.json"), &old)
	for _, d := range old.Documents {
		emit("old", d.Text)
		seeds = append(seeds, d.Text)
	}
	if extra := os.Getenv("WIZ_DIFF_EXTRA_JSONL"); extra != "" { // lines of {"doc": "..."}, for example another corpus
		fh, err := os.Open(extra)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			var rec struct{ Doc string }
			if json.Unmarshal(sc.Bytes(), &rec) == nil {
				emit("extra", rec.Doc)
			}
		}
		fh.Close()
	}
	if dir := os.Getenv("WIZ_DIFF_FUZZ_CORPUS"); dir != "" {
		for _, s := range readFuzzCorpus(t, dir) {
			emit("fuzz", s)
			if len(s) < 4000 {
				seeds = append(seeds, s)
			}
		}
	}
	r := rand.New(rand.NewSource(20261111))
	for i := 0; i < n; i++ {
		var doc string
		switch r.Intn(4) {
		case 0:
			doc = genDoc(r)
		case 1:
			doc = mutate(r, genDoc(r))
		case 2:
			doc = mutate(r, seeds[r.Intn(len(seeds))])
		default:
			doc = mutate(r, mutate(r, seeds[r.Intn(len(seeds))]+" "+genDoc(r)))
		}
		emit("generated", doc)
	}
	// the fix generator: WIZ_DIFF_FORMS documents that vary the two constructs the gate now refuses (fragment variable
	// definitions, surrogate escapes in strings) with the controls around them, so a new disagreement class shows up here.
	nf, _ := strconv.Atoi(os.Getenv("WIZ_DIFF_FORMS"))
	fr := rand.New(rand.NewSource(20261112))
	for i := 0; i < nf; i++ {
		emit("forms", genForm(fr))
	}
	t.Logf("dumped: %v", count)
}
