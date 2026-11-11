// Deliberately bad code: every construct below must be reported by semgrep/wiz-graph-client-rules.yaml (see
// scripts/semgrep-selftest.sh).  Go ignores this directory (testdata); it is never compiled.
package gate

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"reflect"
	"strings"
)

func bad(doc, name string, req *http.Request) {
	_ = fmt.Sprintf("query { %s }", name)         //
	_ = strings.ReplaceAll(doc, "a", name)         //
	var b strings.Builder                          //
	var c bytes.Buffer                             //
	_, _ = b, c
	_ = &tls.Config{InsecureSkipVerify: true}      // skip verify
	_, _ = http.Get("https://example.com")         // package helper
	_ = http.DefaultClient                         // default client
	_ = &http.Client{}                             // no CheckRedirect
	_ = exec.Command("sh", "-c", name)             //
	_, _ = httputil.DumpRequest(req, true)         //
	_ = fmt.Sprintf("%v", req.Header)              //
	log.Println(name)                              // logging
	_ = os.Chmod("/tmp/x", 0o600)                  //
	_ = reflect.ValueOf(req).MethodByName(name)    // reflection
}
