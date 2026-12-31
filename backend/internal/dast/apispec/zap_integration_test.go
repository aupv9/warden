//go:build integration

package apispec_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/dasttest"
)

const zapImage = "ghcr.io/zaproxy/zaproxy:2.17.1"

const awkward = `{"openapi":"3.1.0","info":{"title":"x"},"servers":[{"url":"https://elsewhere.invalid/v2"}],"security":[{"k":[]}],"paths":{
"/tree/{node}":{"put":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Node"}}}}}},
"/form":{"post":{"requestBody":{"content":{"application/x-www-form-urlencoded":{"schema":{"properties":{"a":{"type":"string"},"b":{"type":"integer"}}}}}}}},
"/list":{"get":{"parameters":[{"in":"query","name":"ids[]","schema":{"type":"array","items":{"type":"integer"}}},{"in":"header","name":"X-Trace","required":true,"schema":{"type":"string","enum":["abc"]}}]}}},
"components":{"schemas":{"Node":{"type":["object","null"],"properties":{"name":{"type":"string","example":"root"},"any":{},"children":{"type":"array","items":{"$ref":"#/components/schemas/Node"}}}}}}}`

const schema = `# warden-path: /api/graphql
interface Node { id: ID! }
type User implements Node @key(fields: "id") { id: ID! name(upper: Boolean = false): String friends(f: Filter): [User!]! born: Date }
input Filter { name: String! = "x" nested: Filter kind: Kind }
enum Kind { A B }
scalar Date
union Hit = User
type Query { me: User search(q: String!): [Hit] }
type Mutation { rename(id: ID!, name: String!): User }`

// ZAP's importer accepts what OpenAPI renders and sends every operation to the
// one server in it. Skipped when the image isn't there: it is large.
func TestZAPImportsRenderedDescription(t *testing.T) {
	if err := exec.Command("docker", "image", "inspect", zapImage).Run(); err != nil {
		t.Skip("no ", zapImage)
	}
	for name, src := range map[string]string{"shop": string(dasttest.OpenAPI()), "awkward": awkward, "graphql": schema} {
		t.Run(name, func(t *testing.T) {
			api, ps := apispec.Parse([]byte(src))
			if len(ps) > 0 {
				t.Fatal(ps)
			}
			var mu sync.Mutex
			seen := map[string]string{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
				mu.Lock()
				seen[r.Method+" "+dast.Template(r.URL.EscapedPath(), api.Templates())] = r.URL.RawQuery + "|" + string(b)
				mu.Unlock()
			}))
			defer srv.Close()
			doc, err := api.OpenAPI(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			plan := "env:\n  contexts: [{name: t, urls: ['" + srv.URL + "']}]\n  parameters: {failOnError: true, progressToStdout: true}\n" +
				"jobs:\n  - {type: openapi, parameters: {apiFile: /plan/api.json, targetUrl: '" + srv.URL + "', context: t}}\n"
			if api.Format == "graphql" {
				doc = []byte(api.SDL)
				plan = plan[:strings.Index(plan, "jobs:")] + "jobs:\n  - {type: graphql, parameters: {endpoint: '" + srv.URL + api.GraphQLPath + "', schemaFile: /plan/api.json}}\n"
			}
			for f, b := range map[string][]byte{"api.json": doc, "plan.yaml": []byte(plan)} {
				if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", "apispec-zap-"+name, "--network", "host", "--memory", "2g",
				"-v", dir+":/plan:ro", "--entrypoint", "java", zapImage, "-Xmx1g", "-jar", "/zap/zap-2.17.1.jar", "-dir", "/tmp/zap",
				"-cmd", "-silent", "-notel", "-autorun", "/plan/plan.yaml").CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, o := range api.Operations {
				if got, ok := seen[o.Method+" "+o.Path]; !ok {
					t.Errorf("no request for %s %s", o.Method, o.Path)
				} else {
					t.Logf("%s %s: %s", o.Method, o.Path, got)
				}
			}
			if t.Failed() || strings.Contains(string(out), "error") {
				t.Logf("saw %v\n%s", seen, out)
			}
		})
	}
}
