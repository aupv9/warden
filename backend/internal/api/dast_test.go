package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/notify"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/service/servicetest"
)

type stubVerifier struct {
	mu    sync.Mutex
	res   verify.Result
	err   error
	calls []string // "origin token insecure"
}

func (s *stubVerifier) Check(_ context.Context, o dast.Origin, token string, insecure bool) (verify.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := o.String() + " " + token
	if insecure {
		c += " insecure"
	}
	s.calls = append(s.calls, c)
	return s.res, s.err
}

// A credential's secret, built at test time.
var dastSecret = "hunter" + strings.Repeat("Zq8", 8)

type dastEnv struct {
	*env
	v    *stubVerifier
	seen []string // every response body
}

func newDASTEnv(t *testing.T, opts ...func(*service.Config)) *dastEnv {
	v := &stubVerifier{res: verify.Result{Method: verify.DNS}}
	set := func(c *service.Config) {
		c.DAST = service.DASTConfig{Enabled: true, Caps: dast.Caps{RPS: 50, Connections: 20, Requests: 200000, Minutes: 240},
			RateLimitPerHour: 3, Keys: testKeys(t), Verifier: v}
	}
	e := &dastEnv{env: newEnv(t, append([]func(*service.Config){set}, opts...)...), v: v}
	// Whatever a test does, no secret comes back or is audited.
	t.Cleanup(func() {
		raw, _ := json.Marshal(e.f.AuditLog())
		for _, b := range append(e.seen, string(raw)) {
			if strings.Contains(b, dastSecret) {
				t.Errorf("the secret is in %s", b)
			}
		}
	})
	return e
}

func (e *dastEnv) do(method, path, email string, body any) resp {
	e.t.Helper()
	r := e.env.do(method, path, email, body)
	e.seen = append(e.seen, r.body)
	return r
}

func (e *dastEnv) targets(p uuid.UUID) string { return "/projects/" + p.String() + "/dast/targets" }

func targetBody(key, environment string) map[string]any {
	return map[string]any{"key": key, "name": "Shop", "base_url": "https://" + key + ".example.com", "environment": environment}
}

// target creates one, as the lead, and returns its id and path.
func (e *dastEnv) target(p uuid.UUID, key, environment string) (uuid.UUID, string) {
	e.t.Helper()
	r := e.do("POST", e.targets(p), lead, targetBody(key, environment))
	e.expect(r, 201, "")
	id := uuid.MustParse(r.obj()["id"].(string))
	return id, e.targets(p) + "/" + id.String()
}

func (e *dastEnv) verified(p uuid.UUID, key, environment string) (uuid.UUID, string) {
	id, path := e.target(p, key, environment)
	e.f.SetDASTVerified(id)
	return id, path
}

const reason = "the monthly test of the shop before its release"

// approve requests as the owner and approves as the lead.
func (e *dastEnv) approve(path string, window any) string {
	e.t.Helper()
	r := e.do("POST", path+"/approvals", owner, map[string]any{"version": e.version(path), "reason": reason, "expires_in_days": 30, "window": window})
	e.expect(r, 201, "")
	id := r.obj()["id"].(string)
	e.expect(e.do("POST", "/dast/approvals/"+id+"/decision", lead, map[string]any{"decision": "approve"}), 200, "")
	return id
}

// version is the target's current one, as the owner reads it.
func (e *dastEnv) version(path string) any {
	e.t.Helper()
	return e.do("GET", path, owner, nil).obj()["version"]
}

func (e *dastEnv) scan(path, email, profile string) resp {
	e.t.Helper()
	return e.do("POST", path+"/scans", email, map[string]any{"profile": profile})
}

func fields(r resp) map[string]any {
	if r.Error == nil {
		return nil
	}
	f, _ := r.Error.Metadata["fields"].(map[string]any)
	return f
}

func (e *dastEnv) actions() []string {
	var out []string
	for _, a := range e.f.AuditLog() {
		out = append(out, a.Action)
	}
	return out
}

func TestDASTTargetLifecycle(t *testing.T) {
	e := newDASTEnv(t)
	base := e.targets(e.web)
	r := e.do("POST", base, owner, map[string]any{"key": "shop", "name": " Shop ", "base_url": "https://Shop.Example.com:443/", "environment": "staging"})
	e.expect(r, 201, "")
	x := r.obj()
	ver := x["verification"].(map[string]any)
	token := ver["token"].(string)
	if x["base_url"] != "https://shop.example.com" || x["name"] != "Shop" || x["version"] != 1.0 || x["approval"] != "none" ||
		x["last_scan"] != nil || ver["verified"] != false || len(token) != 32 || ver["dns_name"] != "_warden-verify.shop.example.com" ||
		ver["dns_value"] != "warden-verify="+token || ver["http_url"] != "https://shop.example.com/.well-known/warden-verify" ||
		len(x["actors"].([]any)) != 0 || x["config"].(map[string]any)["include_paths"] == nil {
		t.Fatal(r.body)
	}
	path := base + "/" + x["id"].(string)
	e.expect(e.do("POST", base, owner, targetBody("shop", "staging")), 409, "CONFLICT")
	r = e.do("POST", base, owner, map[string]any{"key": "Shop!", "name": "\x00", "base_url": "https://u:p@x.example/a", "environment": "prod",
		"config": map[string]any{"max_rps": 100000}, "api_spec": "{"})
	e.expect(r, 422, "VALIDATION_FAILED")
	for _, f := range []string{"key", "name", "base_url", "environment", "config.max_rps", "api_spec"} {
		if fields(r)[f] == nil {
			t.Errorf("no problem for %s: %s", f, r.body)
		}
	}

	// A change of what scans do needs the current version, and makes another.
	cfg := x["config"].(map[string]any)
	cfg["exclude_paths"] = []string{"/logout"}
	e.expect(e.do("PATCH", path, owner, map[string]any{"config": cfg}), 422, "VALIDATION_FAILED")
	e.expect(e.do("PATCH", path, owner, map[string]any{"config": cfg, "version": 2}), 409, "VERSION_CONFLICT")
	r = e.do("PATCH", path, owner, map[string]any{"config": cfg, "version": 1})
	e.expect(r, 200, "")
	if r.obj()["version"] != 2.0 {
		t.Fatal(r.body)
	}
	// The same again, or another name, doesn't.
	r = e.do("PATCH", path, owner, map[string]any{"config": cfg, "environment": "staging", "name": "Web shop", "version": 2})
	if r.obj()["version"] != 2.0 || r.obj()["name"] != "Web shop" {
		t.Fatal(r.body)
	}
	e.expect(e.do("PATCH", path, owner, map[string]any{}), 422, "VALIDATION_FAILED")
	// The origin and the key are fixed.
	e.expect(e.do("PATCH", path, owner, map[string]any{"base_url": "https://bank.example"}), 422, "VALIDATION_FAILED")
	r = e.do("GET", path+"/versions?limit=1", viewer, nil)
	if e.expect(r, 200, ""); len(r.items()) != 1 || r.items()[0].(map[string]any)["version"] != 2.0 || r.obj()["next_cursor"] == nil {
		t.Fatal(r.body)
	}
	r = e.do("GET", path+"/versions?cursor="+r.obj()["next_cursor"].(string), viewer, nil)
	if len(r.items()) != 1 || r.items()[0].(map[string]any)["version"] != 1.0 || r.obj()["next_cursor"] != nil {
		t.Fatal(r.body)
	}

	// Archived: listed apart, and nothing can be done with it but bring it back.
	e.f.SetDASTVerified(uuid.MustParse(x["id"].(string)))
	scan := e.scan(path, dev, "passive")
	e.expect(scan, 201, "")
	e.expect(e.do("PATCH", path, owner, map[string]any{"archived": true}), 200, "")
	if s := e.f.ScanRow(uuid.MustParse(scan.obj()["id"].(string))); s.Status != "cancelled" {
		t.Errorf("scan of an archived target: %s", s.Status)
	}
	if n, m := len(e.do("GET", base, viewer, nil).items()), len(e.do("GET", base+"?archived=true", viewer, nil).items()); n != 0 || m != 1 {
		t.Error(n, m)
	}
	e.expect(e.do("GET", base+"?archived=1", viewer, nil), 422, "VALIDATION_FAILED")
	e.expect(e.do("POST", path+"/verify", owner, nil), 409, "CONFLICT")
	e.expect(e.scan(path, dev, "passive"), 409, "CONFLICT")
	e.expect(e.do("PATCH", path, owner, map[string]any{"archived": false}), 200, "")
	if want := []string{"dast.target_created", "dast.target_updated", "dast.target_updated", "dast.scan_started", "dast.target_updated", "dast.target_updated"}; !slices.Equal(e.actions(), want) {
		t.Error(e.actions())
	}
}

func TestDASTVerification(t *testing.T) {
	e := newDASTEnv(t)
	_, path := e.target(e.web, "shop", "staging")
	token := e.do("GET", path, viewer, nil).obj()["verification"].(map[string]any)["token"].(string)
	e.expect(e.scan(path, dev, "passive"), 409, "DAST_NOT_VERIFIED")
	e.expect(e.do("POST", path+"/verify", dev, nil), 403, "FORBIDDEN")
	r := e.do("POST", path+"/verify", owner, nil)
	e.expect(r, 200, "")
	if v := r.obj()["verification"].(map[string]any); v["verified"] != true || v["method"] != "dns" || v["error"] != nil || v["verified_at"] == nil {
		t.Fatal(r.body)
	}
	if len(e.v.calls) != 1 || e.v.calls[0] != "https://shop.example.com "+token {
		t.Fatal(e.v.calls)
	}
	// A later failure ends it: the host may have changed hands.
	e.v.res = verify.Result{Error: verify.Mismatch}
	r = e.do("POST", path+"/verify", owner, nil)
	if v := r.obj()["verification"].(map[string]any); v["verified"] != false || v["method"] != nil || v["error"] != "mismatch" || v["checked_at"] == nil {
		t.Fatal(r.body)
	}
	e.expect(e.scan(path, dev, "passive"), 409, "DAST_NOT_VERIFIED")
	for range 18 {
		e.expect(e.do("POST", path+"/verify", owner, nil), 200, "")
	}
	r = e.do("POST", path+"/verify", owner, nil)
	if e.expect(r, 429, "RATE_LIMITED"); r.header.Get("Retry-After") == "" || len(e.v.calls) != 20 {
		t.Fatal(r.header, len(e.v.calls))
	}
	// Not knowing what must not be reached says nothing about the host.
	e.f.Now = e.f.Now.Add(2 * time.Hour)
	e.v.res = verify.Result{Method: verify.DNS}
	e.expect(e.do("POST", path+"/verify", owner, nil), 200, "")
	e.v.res, e.v.err = verify.Result{}, errors.New("the database doesn't resolve")
	e.expect(e.do("POST", path+"/verify", owner, nil), 500, "INTERNAL")
	if v := e.do("GET", path, viewer, nil).obj()["verification"].(map[string]any); v["verified"] != true || v["error"] != nil {
		t.Fatal(v)
	}
	if a := e.actions(); !slices.Contains(a, "dast.target_verified") || !slices.Contains(a, "dast.target_unverified") {
		t.Error(a)
	}
}

func TestDASTApprovals(t *testing.T) {
	e := newDASTEnv(t)
	_, path := e.target(e.web, "shop", "production")
	window := map[string]any{"days": []int{1}, "start": "10:00", "end": "14:00", "timezone": "UTC"}
	ask := map[string]any{"version": 1, "reason": reason, "expires_in_days": 30, "window": window}
	e.expect(e.do("POST", path+"/approvals", owner, ask), 409, "DAST_NOT_VERIFIED")
	e.f.SetDASTVerified(uuid.MustParse(path[len(path)-36:]))
	e.expect(e.do("POST", path+"/approvals", dev, ask), 403, "FORBIDDEN")
	r := e.do("POST", path+"/approvals", owner, map[string]any{"reason": "short", "expires_in_days": 181, "window": nil})
	if e.expect(r, 422, "VALIDATION_FAILED"); len(fields(r)) != 4 || fields(r)["version"] == nil {
		t.Fatal(r.body)
	}
	bad := map[string]any{"days": []int{1, 1}, "start": "10:00", "end": "10:00", "timezone": "Nowhere"}
	e.expect(e.do("POST", path+"/approvals", owner, map[string]any{"version": 1, "reason": reason, "expires_in_days": 1, "window": bad}), 422, "VALIDATION_FAILED")

	decide := func(id, email, decision, note string) resp {
		return e.do("POST", "/dast/approvals/"+id+"/decision", email, map[string]any{"decision": decision, "note": note})
	}
	r = e.do("POST", path+"/approvals", lead, ask)
	e.expect(r, 201, "")
	id := r.obj()["id"].(string)
	if r.obj()["can_decide"] != false || r.obj()["status"] != "pending" || r.obj()["current"] != true {
		t.Fatal(r.body)
	}
	e.expect(e.do("POST", path+"/approvals", owner, ask), 409, "CONFLICT")
	events := e.f.Outbox()
	if len(events) != 1 || events[0].Type != notify.DASTApprovalRequested || events[0].Payload.ApprovalID.String() != id ||
		*events[0].Payload.ActorID != e.u[lead] {
		t.Fatalf("%+v", events)
	}
	// Never one's own, however senior, and never by someone who only manages targets.
	e.expect(decide(id, lead, "approve", ""), 403, "FORBIDDEN")
	e.expect(decide(id, lead, "reject", "changed my mind"), 403, "FORBIDDEN")
	e.expect(decide(id, owner, "approve", ""), 403, "FORBIDDEN")
	e.expect(decide(id, admin, "approve", ""), 403, "FORBIDDEN")
	lead2 := "lead2@acme.test"
	e.f.AddMember(e.org, e.f.AddUser(lead2), "security_lead")
	e.expect(decide(id, lead2, "revoke", "not approved yet"), 409, "CONFLICT")
	e.expect(decide(id, lead2, "reject", " "), 422, "VALIDATION_FAILED")
	e.expect(decide(id, lead2, "maybe", ""), 422, "VALIDATION_FAILED")
	if r = e.do("GET", "/dast/approvals?status=pending", lead2, nil); len(r.items()) != 1 || r.items()[0].(map[string]any)["can_decide"] != true {
		t.Fatal(r.body)
	}
	if n := e.do("GET", "/dast", lead2, nil).obj()["pending_approvals"]; n != 1.0 {
		t.Fatal(n)
	}
	// Someone without the project doesn't see it.
	if r = e.do("GET", "/dast/approvals", outsider, nil); len(r.items()) != 0 || e.do("GET", "/dast", outsider, nil).obj()["pending_approvals"] != 0.0 {
		t.Fatal(r.body)
	}
	e.expect(decide(id, outsider, "approve", ""), 404, "NOT_FOUND")

	// The target changed after the request: what was asked for is gone.
	cfg := e.do("GET", path, owner, nil).obj()["config"].(map[string]any)
	cfg["max_rps"] = 1
	e.expect(e.do("PATCH", path, owner, map[string]any{"config": cfg, "version": 1}), 200, "")
	e.expect(decide(id, lead2, "approve", ""), 409, "CONFLICT")
	if n := e.do("GET", "/dast", lead2, nil).obj()["pending_approvals"]; n != 0.0 {
		t.Fatal(n)
	}
	// A request is about the version its author read. Else the lead, who changed
	// the target a moment ago, would approve what only they have seen.
	r = e.do("POST", path+"/approvals", owner, ask)
	if e.expect(r, 409, "VERSION_CONFLICT"); len(e.do("GET", path+"/approvals", viewer, nil).items()) != 1 {
		t.Fatal("a request about another version was made")
	}
	ask["version"] = 2
	r = e.do("POST", path+"/approvals", owner, ask) // the outdated one isn't in the way
	e.expect(r, 201, "")
	id = r.obj()["id"].(string)
	e.expect(e.scan(path, dev, "full"), 409, "DAST_NOT_APPROVED")
	r = decide(id, lead2, "approve", "")
	if e.expect(r, 200, ""); r.obj()["status"] != "approved" || r.obj()["decided_by"].(map[string]any)["email"] != lead2 {
		t.Fatal(r.body)
	}
	e.expect(decide(id, lead2, "approve", ""), 409, "CONFLICT")
	// Two requests and one decision, told to who asked: the refused ones aren't events.
	if events = e.f.Outbox(); len(events) != 3 || events[2].Type != notify.DASTApprovalDecided || events[2].Payload.ApprovalID.String() != id ||
		*events[2].Payload.UserID != e.u[owner] || events[2].Payload.Decision != "approve" {
		t.Fatalf("%+v", events)
	}
	if r = e.do("GET", path, viewer, nil); r.obj()["approval"] != "approved" || r.obj()["approval_expires_at"] == nil {
		t.Fatal(r.body)
	}
	// Monday noon is inside the window; 14:00 is not.
	scan := e.scan(path, dev, "full")
	e.expect(scan, 201, "")
	// Revoking stops what runs on it.
	e.expect(decide(id, dev, "revoke", "stop"), 403, "FORBIDDEN")
	e.expect(decide(id, owner, "revoke", "the shop is on sale"), 200, "")
	if s := e.f.ScanRow(uuid.MustParse(scan.obj()["id"].(string))); s.Status != "cancelled" || *s.ErrorCode != "DAST_NOT_APPROVED" {
		t.Fatalf("%+v", s)
	}
	e.expect(e.scan(path, dev, "full"), 409, "DAST_NOT_APPROVED")
	id = e.approve(path, window)
	e.f.Now = e.f.Now.Add(3 * time.Hour)
	e.expect(e.scan(path, dev, "full"), 409, "DAST_OUTSIDE_WINDOW")
	e.f.Now = e.f.Now.Add(31 * 24 * time.Hour)
	if r = e.do("GET", path+"/approvals", viewer, nil); r.items()[0].(map[string]any)["status"] != "expired" || r.items()[0].(map[string]any)["id"] != id {
		t.Fatal(r.body)
	}
	if e.do("GET", path, viewer, nil).obj()["approval"] != "expired" {
		t.Fatal("approval state")
	}
	e.expect(decide(id, lead2, "revoke", "too late"), 409, "CONFLICT")
	if r = e.do("GET", "/dast/approvals?status=expired&limit=1", lead2, nil); len(r.items()) != 1 || r.obj()["next_cursor"] == nil {
		t.Fatal(r.body)
	}
	if r = e.do("GET", "/dast/approvals?limit=2&cursor="+r.obj()["next_cursor"].(string), lead2, nil); len(r.items()) != 2 {
		t.Fatal(r.body)
	}
	e.expect(e.do("GET", "/dast/approvals?status=open&limit=0&cursor=x", lead2, nil), 422, "VALIDATION_FAILED")
}

func TestDASTCredentials(t *testing.T) {
	e := newDASTEnv(t)
	tid, path := e.target(e.web, "shop", "staging")
	creds := path + "/credentials"
	header := map[string]any{"actor": "customer", "kind": "header", "config": map[string]any{"header_name": "X-Api-Key"}, "secret": map[string]any{"value": dastSecret}}
	e.expect(e.do("POST", creds, dev, header), 403, "FORBIDDEN")
	e.expect(e.do("GET", creds, dev, nil), 403, "FORBIDDEN")
	r := e.do("POST", creds, owner, header)
	e.expect(r, 201, "")
	first := r.obj()["id"].(string)
	if r.obj()["is_default"] != true || r.obj()["secret"] != nil || r.obj()["last_error"] != nil {
		t.Fatal(r.body) // the first one is the default although it didn't say so
	}
	row := e.f.DASTCredentialRow(uuid.MustParse(first))
	if len(row.SecretEnc) == 0 || strings.Contains(string(row.SecretEnc), dastSecret) || row.KeyID != "k1" {
		t.Fatalf("%q", row.SecretEnc)
	}
	e.expect(e.do("POST", creds, owner, header), 409, "CONFLICT")
	r = e.do("POST", creds, owner, map[string]any{"actor": "clerk", "is_default": true, "kind": "login",
		"config": map[string]any{"login": map[string]any{"path": "/login", "format": "form", "fields": map[string]any{"email": "{username}", "pw": "{password}", "code": "{totp}"}}},
		"secret": map[string]any{"username": "clerk@shop.example", "password": dastSecret, "totp_secret": "abcd efgh ijkl mnop qrst"}})
	e.expect(r, 201, "")
	second := r.obj()["id"].(string)
	defaults := func() (out []string) {
		for _, x := range e.do("GET", creds, lead, nil).items() {
			if c := x.(map[string]any); c["is_default"] == true {
				out = append(out, c["actor"].(string))
			}
		}
		return out
	}
	if d := defaults(); !slices.Equal(d, []string{"clerk"}) {
		t.Fatal(d)
	}
	// Exactly one default stays, whatever is changed or deleted.
	e.expect(e.do("PATCH", creds+"/"+second, owner, map[string]any{"is_default": false}), 422, "VALIDATION_FAILED")
	e.expect(e.do("PATCH", creds+"/"+first, owner, map[string]any{"is_default": true}), 200, "")
	if d := defaults(); !slices.Equal(d, []string{"customer"}) {
		t.Fatal(d)
	}
	// Moving a stored secret to another header, or another kind, takes the secret.
	for _, b := range []map[string]any{{"config": map[string]any{"header_name": "X-Echo"}}, {"kind": "bearer"}, {"kind": "bearer", "config": map[string]any{}}} {
		if r = e.do("PATCH", creds+"/"+first, owner, b); fields(r)["secret"] == nil {
			t.Fatalf("%v: %s", b, r.body)
		}
	}
	before := e.f.DASTCredentialRow(uuid.MustParse(first)).SecretEnc
	e.expect(e.do("PATCH", creds+"/"+first, owner, map[string]any{"kind": "bearer", "secret": map[string]any{"value": dastSecret}}), 200, "")
	if row = e.f.DASTCredentialRow(uuid.MustParse(first)); row.Kind != "bearer" || row.Config.HeaderName != "" || string(row.SecretEnc) == string(before) {
		t.Fatalf("%+v", row.Config)
	}

	// A target with credentials can't be scanned, or a credential tried, before
	// something tells whether an actor is signed in.
	e.f.SetDASTVerified(tid)
	if r = e.scan(path, dev, "passive"); fields(r)["auth_check"] == nil {
		t.Fatal(r.body)
	}
	if r = e.do("POST", creds+"/"+first+"/test", owner, nil); fields(r)["auth_check"] == nil {
		t.Fatal(r.body)
	}
	cfg := e.do("GET", path, owner, nil).obj()["config"].(map[string]any)
	cfg["auth_check"] = map[string]any{"path": "/me", "status": 200, "body_contains": ""}
	r = e.do("PATCH", path, owner, map[string]any{"config": cfg, "version": 5}) // two actors, a default and a kind later
	e.expect(r, 200, "")
	e.expect(e.do("POST", creds+"/"+first+"/test", dev, nil), 403, "FORBIDDEN")
	r = e.do("POST", creds+"/"+first+"/test", owner, nil)
	if e.expect(r, http.StatusAccepted, ""); r.obj()["actor"] != "customer" {
		t.Fatal(r.body)
	}
	if j := e.f.DASTCredentialTests(); len(j) != 1 || j[0].CredentialID.String() != first || j[0].OrgID != e.org {
		t.Fatal(j)
	}
	scan := e.scan(path, dev, "passive")
	e.expect(scan, 201, "")
	e.expect(e.do("POST", creds+"/"+first+"/test", owner, nil), 409, "DAST_SCAN_RUNNING")
	e.expect(e.do("POST", "/scans/"+scan.obj()["id"].(string)+"/cancel", dev, nil), 200, "")
	for range 9 {
		e.expect(e.do("POST", creds+"/"+first+"/test", owner, nil), 202, "")
	}
	e.expect(e.do("POST", creds+"/"+first+"/test", owner, nil), 429, "RATE_LIMITED")

	if r = e.do("DELETE", creds+"/"+first, owner, nil); r.code != 204 {
		t.Fatal(r.body)
	}
	if d := defaults(); !slices.Equal(d, []string{"clerk"}) {
		t.Fatal(d)
	}
	e.expect(e.do("DELETE", creds+"/"+first, owner, nil), 404, "NOT_FOUND")
	// Another target's credential isn't found through this one.
	_, other := e.target(e.web, "blog", "staging")
	e.expect(e.do("DELETE", other+"/credentials/"+second, owner, nil), 404, "NOT_FOUND")
	e.expect(e.do("PATCH", other+"/credentials/"+second, owner, map[string]any{"is_default": true}), 404, "NOT_FOUND")
}

// An approval covers the credentials its approver was asked about: any change,
// so any new secret, makes a new version, which nobody has approved.
func TestDASTCredentialVersions(t *testing.T) {
	e := newDASTEnv(t, func(c *service.Config) { c.DAST.RateLimitPerHour = 0 })
	type m = map[string]any
	_, path := e.verified(e.web, "shop", "staging")
	creds := path + "/credentials"
	version, approval := 1, ""
	var config string
	state := func() m {
		x := e.do("GET", path, owner, nil).obj()
		raw, _ := json.Marshal(x["config"])
		if config == "" {
			config = string(raw)
		}
		if config != string(raw) {
			t.Fatalf("the config changed: %s", raw)
		}
		return x
	}
	approve := func(actors string) {
		t.Helper()
		approval = e.approve(path, nil)
		a := e.do("GET", path+"/approvals", lead, nil).items()[0].(m)
		conforms(t, "DastApproval", a)
		for _, x := range a["actors"].([]any) {
			delete(x.(m), "secret_set_at")
		}
		if a["id"] != approval || fmt.Sprint(a["actors"]) != actors || a["version"] != float64(version) || a["current"] != true {
			t.Fatalf("%v, want actors %s of version %d", a, actors, version)
		}
	}
	x := e.do("GET", path, owner, nil).obj()
	cfg := x["config"].(m)
	cfg["auth_check"] = m{"path": "/me", "status": 200, "body_contains": ""}
	e.expect(e.do("PATCH", path, owner, m{"config": cfg, "version": 1}), 200, "")
	version = 2
	approve("[]")

	var alice, bob string
	const both = "[map[identity:<nil> is_default:false kind:bearer login:<nil> name:alice] map[identity:bob is_default:true kind:basic login:<nil> name:bob]]"
	bobs := func(user, password string) func() resp {
		return func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"secret": m{"username": user, "password": password}})
		}
	}
	only := func(kind, identity string) string {
		return fmt.Sprintf("[map[identity:%s is_default:true kind:%s login:<nil> name:bob]]", identity, kind)
	}
	signsIn := func(identity, fields string) string {
		return fmt.Sprintf("[map[identity:%s is_default:true kind:login login:map[fields:[%s] path:/login] name:bob]]", identity, fields)
	}
	login := func(fields m) func() resp {
		return func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"kind": "login", "config": m{"login": m{"path": "/login", "format": "json", "fields": fields}}, "secret": m{"username": "customer", "password": dastSecret}})
		}
	}
	for _, c := range []struct {
		name   string
		change func() resp
		actors string // "" when the version must stay
	}{
		{"add", func() resp {
			r := e.do("POST", creds, owner, m{"actor": "alice", "kind": "header", "config": m{"header_name": "X-Key"}, "secret": m{"value": dastSecret}})
			alice = r.obj()["id"].(string)
			return r
		}, "[map[identity:<nil> is_default:true kind:header login:<nil> name:alice]]"},
		{"config", func() resp {
			return e.do("PATCH", creds+"/"+alice, owner, m{"config": m{"header_name": "X-Other"}, "secret": m{"value": dastSecret}})
		}, "[map[identity:<nil> is_default:true kind:header login:<nil> name:alice]]"},
		{"kind", func() resp {
			return e.do("PATCH", creds+"/"+alice, owner, m{"kind": "bearer", "secret": m{"value": dastSecret}})
		}, "[map[identity:<nil> is_default:true kind:bearer login:<nil> name:alice]]"},
		{"another token, of anyone", func() resp { return e.do("PATCH", creds+"/"+alice, owner, m{"secret": m{"value": dastSecret + "2"}}) },
			"[map[identity:<nil> is_default:true kind:bearer login:<nil> name:alice]]"},
		{"the same token", func() resp { return e.do("PATCH", creds+"/"+alice, owner, m{"secret": m{"value": dastSecret + "2"}}) },
			"[map[identity:<nil> is_default:true kind:bearer login:<nil> name:alice]]"},
		{"nothing new", func() resp {
			return e.do("PATCH", creds+"/"+alice, owner, m{"kind": "bearer", "is_default": true, "config": m{}})
		}, ""},
		{"refused", func() resp { return e.do("PATCH", creds+"/"+alice, owner, m{"kind": "basic"}) }, ""},
		{"add another", func() resp {
			r := e.do("POST", creds, owner, m{"actor": "bob", "kind": "basic", "is_default": true, "config": m{}, "secret": m{"username": "bob", "password": dastSecret}})
			bob = r.obj()["id"].(string)
			conforms(t, "DastCredential", r.obj())
			if r.obj()["identity"] != "bob" {
				t.Fatal(r.body)
			}
			return r
		}, both},
		{"default", func() resp { return e.do("PATCH", creds+"/"+alice, owner, m{"is_default": true}) },
			"[map[identity:<nil> is_default:true kind:bearer login:<nil> name:alice] map[identity:bob is_default:false kind:basic login:<nil> name:bob]]"},
		{"delete", func() resp { return e.do("DELETE", creds+"/"+alice, owner, nil) }, only("basic", "bob")},
		{"password", bobs("bob", dastSecret+"3"), only("basic", "bob")},
		{"the same password", bobs("bob", dastSecret+"3"), only("basic", "bob")},
		{"token behind a fixed user name", bobs("x-access-token", dastSecret), only("basic", "x-access-token")},
		{"user name", bobs("admin", dastSecret), only("basic", "admin")},
		{"key as the user name", bobs(dastSecret+strings.Repeat("a1B", 9), dastSecret), only("basic", "<nil>")},
		{"password behind a key", bobs(dastSecret+strings.Repeat("a1B", 9), dastSecret+"3"), only("basic", "<nil>")},
		{"password as the user name", bobs(dastSecret, dastSecret), only("basic", "<nil>")},
		{"client", func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"kind": "oauth2_client_credentials", "config": m{"token_path": "/token"}, "secret": m{"client_id": "c1", "client_secret": dastSecret}})
		}, only("oauth2_client_credentials", "c1")},
		{"client secret", func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"secret": m{"client_id": "c1", "client_secret": dastSecret + "2"}})
		}, only("oauth2_client_credentials", "c1")},
		{"client id", func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"secret": m{"client_id": "c2", "client_secret": dastSecret}})
		}, only("oauth2_client_credentials", "c2")},
		{"login", func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"kind": "login", "config": m{"login": m{"path": "/login", "format": "json", "fields": m{"p": "{password}"}}}, "secret": m{"password": dastSecret}})
		}, signsIn("<nil>", "map[name:p value:password]")},
		{"login by password alone", func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"secret": m{"password": dastSecret + "2"}})
		}, signsIn("<nil>", "map[name:p value:password]")},
		// The user name isn't what decides whose it is, so the approver sees what is.
		{"key in another field", login(m{"api_key": "{password}", "client_note": "{username}"}),
			signsIn("customer", "map[name:api_key value:password] map[name:client_note value:username]")},
		{"another key, same user name", func() resp {
			return e.do("PATCH", creds+"/"+bob, owner, m{"secret": m{"username": "customer", "password": dastSecret + "2"}})
		}, signsIn("customer", "map[name:api_key value:password] map[name:client_note value:username]")},
		{"two user names", login(m{"a": "{username}", "b": "{username}", "p": "{password}"}),
			signsIn("<nil>", "map[name:a value:username] map[name:b value:username] map[name:p value:password]")},
		{"a fixed account", login(m{"email": "admin@shop.example", "p": "{password}", "x": "{username}"}),
			signsIn("customer", "map[name:email value:fixed] map[name:p value:password] map[name:x value:username]")},
	} {
		if state()["approval"] != "approved" {
			t.Fatal(c.name, "starts without an approval")
		}
		if r := c.change(); r.code >= 300 && c.name != "refused" {
			t.Fatal(c.name, r.body)
		}
		if c.actors == "" {
			if x := state(); x["version"] != float64(version) || x["approval"] != "approved" {
				t.Fatalf("%s: version %v %v", c.name, x["version"], x["approval"])
			}
			continue
		}
		version++
		if x := state(); x["version"] != float64(version) || x["approval"] != "none" {
			t.Fatalf("%s: version %v, want %d; %v", c.name, x["version"], version, x["approval"])
		}
		e.expect(e.scan(path, dev, "full"), 409, "DAST_NOT_APPROVED")
		if a := e.do("GET", path+"/approvals", viewer, nil).items()[0].(m); a["id"] != approval || a["current"] != false {
			t.Fatal(c.name, a)
		}
		approve(c.actors)
	}
	v := e.do("GET", path+"/versions", viewer, nil).items()[0].(m)
	conforms(t, "DastTargetVersion", v)
	if v["version"] != float64(version) || !strings.Contains(fmt.Sprint(v["actors"]), "bob") {
		t.Fatal(v)
	}
	conforms(t, "DastActor", v["actors"].([]any)[0].(m))

	// Whose accounts they are is for who manages the target or approves.
	e.f.AddProjectMember(e.web, e.u[outsider], "viewer")
	for who, sees := range map[string]bool{lead: true, admin: true, owner: true, dev: false, viewer: false, outsider: false} {
		for _, p := range []string{path + "/versions", path + "/approvals", "/dast/approvals"} {
			if r := e.do("GET", p, who, nil); r.code != 200 || strings.Contains(r.body, `"identity":"customer"`) != sees || strings.Contains(r.body, `"path":"/login"`) != sees || strings.Contains(r.body, "admin@shop") || !strings.Contains(r.body, `"name":"bob"`) {
				t.Errorf("%s as %.5s: %d %.300s", p, who, r.code, r.body)
			}
		}
	}

	// A request made before the change can't be approved after it.
	r := e.do("POST", path+"/approvals", owner, m{"version": version, "reason": reason, "expires_in_days": 30, "window": nil})
	e.expect(r, 201, "")
	e.expect(e.do("DELETE", creds+"/"+bob, owner, nil), 204, "")
	e.expect(e.do("POST", "/dast/approvals/"+r.obj()["id"].(string)+"/decision", lead, m{"decision": "approve"}), 409, "CONFLICT")
	audits := 0
	for _, a := range e.f.AuditLog() {
		if strings.HasPrefix(a.Action, "dast.credential_") && a.Data["version"] != nil {
			audits++
		}
	}
	if audits != 25 {
		t.Errorf("%d audit entries name the new version", audits)
	}
}

func TestDASTCredentialValidation(t *testing.T) {
	e := newDASTEnv(t)
	_, path := e.target(e.web, "shop", "staging")
	type m = map[string]any
	login := func(change func(l, s m)) m {
		l := m{"path": "/login", "format": "json", "fields": m{"user": "{username}", "pass": "{password}"}}
		s := m{"username": "u", "password": dastSecret}
		change(l, s)
		return m{"actor": "a", "kind": "login", "config": m{"login": l}, "secret": s}
	}
	cred := func(kind string, config, secret m) m {
		return m{"actor": "a", "kind": kind, "config": config, "secret": secret}
	}
	header := func(name, value string) m { return cred("header", m{"header_name": name}, m{"value": value}) }
	v := m{"value": dastSecret}
	for name, c := range map[string]struct {
		body  m
		field string
	}{
		"host":              {header("Host", dastSecret), "config.header_name"},
		"length":            {header("content-length", "0"), "config.header_name"},
		"transfer encoding": {header("Transfer-Encoding", "chunked"), "config.header_name"},
		"connection":        {header("Connection", "x"), "config.header_name"},
		"proxy":             {header("Proxy-Authorization", dastSecret), "config.header_name"},
		"warden":            {header("X-WARDEN-Actor", dastSecret), "config.header_name"},
		"method header":     {header("X-HTTP-Method-Override", "DELETE"), "config.header_name"},
		"body header":       {header("Content-Type", "text/plain"), "config.header_name"},
		"URL header":        {header("x-original-url", "/admin"), "config.header_name"},
		"cookie":            {header("Cookie", dastSecret), "config.header_name"},
		"no header":         {header("", dastSecret), "config.header_name"},
		"not ASCII":         {header("X-Ap\u0130-Key", dastSecret), "config.header_name"},
		"header injection":  {header("X-A: b\r\nHost", dastSecret), "config.header_name"},
		"value injection":   {header("X-A", dastSecret+"\r\nHost: evil"), "secret.value"},
		"nul":               {header("X-A", dastSecret+"\x00"), "secret.value"},
		"pasted newline":    {header("X-A", dastSecret+"\n"), "secret.value"},
		"empty":             {header("X-A", ""), "secret.value"},
		"unused config":     {cred("bearer", m{"header_name": "X-A"}, v), "config.header_name"},
		"unused secret":     {cred("bearer", m{}, m{"value": dastSecret, "password": dastSecret}), "secret.password"},
		"bearer prefix":     {cred("bearer", m{}, m{"value": "Bearer " + dastSecret}), "secret.value"},
		"basic colon":       {cred("basic", m{}, m{"username": "a:b", "password": dastSecret}), "secret.username"},
		"two cookies":       {cred("cookie", m{"cookie_name": "sid"}, m{"value": "a; admin=1"}), "secret.value"},
		"cookie name":       {cred("cookie", m{"cookie_name": "a=b"}, v), "config.cookie_name"},
		// The secret goes to the target and nowhere else.
		"oauth elsewhere":    {cred("oauth2_client_credentials", m{"token_path": "https://evil.example/token"}, m{"client_id": "a", "client_secret": dastSecret}), "config.token_path"},
		"oauth host by path": {cred("oauth2_client_credentials", m{"token_path": "//evil.example/token"}, m{"client_id": "a", "client_secret": dastSecret}), "config.token_path"},
		"oauth scope":        {cred("oauth2_client_credentials", m{"token_path": "/t", "scope": "a&grant_type=x\""}, m{"client_id": "a", "client_secret": dastSecret}), "config.scope"},
		"login missing":      {cred("login", m{}, m{"username": "a", "password": dastSecret}), "config.login"},
		"login elsewhere":    {login(func(l, _ m) { l["path"] = "//evil.example" }), "config.login.path"},
		"login names": {login(func(l, _ m) {
			for i := range 5 {
				l["fields"].(m)[strings.Repeat("<", 100)+strconv.Itoa(i)] = "x"
			}
		}), "config.login.fields"},
		"login format":         {login(func(l, _ m) { l["format"] = "xml" }), "config.login.format"},
		"part of a value":      {login(func(l, _ m) { l["fields"] = m{"p": "x{password}"} }), "config.login.fields"},
		"no password field":    {login(func(l, _ m) { l["fields"] = m{"user": "{username}"} }), "config.login.fields"},
		"password in config":   {login(func(l, _ m) { l["fields"] = m{"a": "{password}", "password": "abc"} }), "config.login.fields"},
		"username unused":      {login(func(l, _ m) { l["fields"] = m{"p": "{password}"} }), "secret.username"},
		"totp missing":         {login(func(l, _ m) { l["fields"] = m{"p": "{password}", "u": "{username}", "o": "{totp}"} }), "secret.totp_secret"},
		"totp unused":          {login(func(_, s m) { s["totp_secret"] = "ABCDEFGHIJKLMNOP" }), "secret.totp_secret"},
		"method field":         {login(func(l, _ m) { l["fields"] = m{"p": "{password}", "u": "{username}", "_method": "DELETE"} }), "config.login.fields"},
		"method field, secret": {login(func(l, _ m) { l["fields"] = m{"p": "{password}", "_Method": "{username}"} }), "config.login.fields"},
		"method as the csrf":   {login(func(l, _ m) { l["csrf_path"], l["csrf_field"] = "/login", "_method" }), "config.login.csrf_field"},
		"long field name":      {login(func(l, _ m) { l["fields"] = m{"p": "{password}", "u": "{username}", strings.Repeat("\u00e9", 65): ""} }), "config.login.fields"},
		"half a csrf":          {login(func(l, _ m) { l["csrf_path"] = "/login" }), "config.login.csrf_field"},
		"csrf takes the field": {login(func(l, _ m) { l["csrf_path"], l["csrf_field"] = "/login", "pass" }), "config.login.csrf_field"},
		"token pointer":        {login(func(l, _ m) { l["token_pointer"] = "access_token" }), "config.login.token_pointer"},
		"kind":                 {cred("ntlm", m{}, v), "kind"},
		"anonymous":            {m{"actor": "anonymous", "kind": "bearer", "secret": v}, "actor"},
		"actor":                {m{"actor": "Admin+x", "kind": "bearer", "secret": v}, "actor"},
	} {
		r := e.do("POST", path+"/credentials", owner, c.body)
		if r.code != 422 || fields(r)[c.field] == nil {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	ok := login(func(l, _ m) {
		l["csrf_path"], l["csrf_field"], l["token_pointer"] = "/login", "csrf", "/data/access~1token"
	})
	e.expect(e.do("POST", path+"/credentials", owner, ok), 201, "")
}

// A sign-in is a POST nobody approved: it stays out of what the target excludes,
// whichever of the two is set first.
func TestDASTSignInOutsideExcludedPaths(t *testing.T) {
	e := newDASTEnv(t)
	type m = map[string]any
	_, path := e.target(e.web, "shop", "production")
	cfg := e.do("GET", path, owner, nil).obj()["config"].(m)
	exclude := func(version int, paths ...string) resp {
		cfg["exclude_paths"], cfg["include_paths"] = paths, []string{"/shop"}
		return e.do("PATCH", path, owner, m{"config": cfg, "version": version})
	}
	e.expect(exclude(1, "/admin", "/logout"), 200, "")
	creds := path + "/credentials"
	login := func(actor, path, csrf string) m {
		l := m{"path": path, "format": "json", "fields": m{"confirm": "yes", "pw": "{password}"}}
		if csrf != "" {
			l["csrf_path"], l["csrf_field"] = csrf, "csrf"
		}
		return m{"actor": actor, "kind": "login", "config": m{"login": l}, "secret": m{"password": dastSecret}}
	}
	oauth := func(path string) m {
		return m{"actor": "api", "kind": "oauth2_client_credentials", "config": m{"token_path": path}, "secret": m{"client_id": "c", "client_secret": dastSecret}}
	}
	for _, c := range []struct {
		body  m
		field string
	}{
		{login("a", "/admin/purge", ""), "config.login.path"},
		{login("a", "/ADMIN", ""), "config.login.path"},
		{login("a", "/login", "/logout/"), "config.login.csrf_path"},
		{oauth("/admin/token"), "config.token_path"},
	} {
		if r := e.do("POST", creds, owner, c.body); r.code != 422 || fields(r)[c.field] == nil {
			t.Errorf("%v: %d %s", c.body["config"], r.code, r.body)
		}
	}
	// Outside include_paths is where a login often is.
	r := e.do("POST", creds, owner, login("clerk", "/login", "/login/page"))
	e.expect(r, 201, "")
	id := r.obj()["id"].(string)
	e.expect(e.do("POST", creds, owner, oauth("/oauth/token")), 201, "")
	moved := login("clerk", "/admin/purge", "")
	if r = e.do("PATCH", creds+"/"+id, owner, m{"config": moved["config"], "secret": moved["secret"]}); fields(r)["config.login.path"] == nil {
		t.Fatal(r.body)
	}
	for _, p := range []string{"/login", "/Login/Page", "/oauth"} {
		if r = exclude(4, "/admin", p); r.code != 422 || fields(r)["config.exclude_paths"] == nil {
			t.Errorf("%s: %d %s", p, r.code, r.body)
		}
	}
	if v := e.version(path); v != 4.0 {
		t.Fatal(v)
	}
	e.expect(exclude(4, "/admin", "/loginx"), 200, "")
}

// Reading an API description takes seconds of a core at worst: not for whoever
// may not save it, not while a transaction is open, and not many at once.
func TestDASTSpecIsParsedApart(t *testing.T) {
	var calls atomic.Int32
	parse := make(chan func(), 1)
	e := newDASTEnv(t, func(c *service.Config) {
		c.DAST.ParseSpec = func(b []byte) (*apispec.API, []apispec.Problem) {
			calls.Add(1)
			select {
			case f := <-parse:
				f()
			default:
			}
			return apispec.Parse(b)
		}
	})
	const spec = `{"openapi":"3.0.0","info":{"title":"Shop"},"paths":{"/a":{"get":{}}}}`
	_, path := e.target(e.web, "shop", "staging")
	body := targetBody("blog", "staging")
	body["api_spec"] = spec
	change := map[string]any{"api_spec": spec, "version": 1}
	e.expect(e.do("POST", e.targets(e.web), dev, body), 403, "FORBIDDEN")
	e.expect(e.do("PATCH", path, dev, change), 403, "FORBIDDEN")
	e.expect(e.do("PATCH", path, outsider, change), 404, "NOT_FOUND")
	if n := calls.Load(); n != 0 {
		t.Fatalf("parsed %d times for people who may not save it", n)
	}
	// The fake database runs one transaction at a time, so this ends only if
	// none is open while the description is parsed. What it finds then is
	// checked again: someone else's change isn't overwritten.
	open := make(chan int, 1)
	parse <- func() {
		done := make(chan int, 1)
		go func() {
			done <- e.env.do("PATCH", path, lead, map[string]any{"environment": "ephemeral", "version": 1}).code
		}()
		select {
		case code := <-done:
			open <- code
		case <-time.After(5 * time.Second):
			open <- 0
		}
	}
	r := e.do("PATCH", path, owner, change)
	if code := <-open; code != 200 {
		t.Fatalf("a transaction was open during the parse (%d)", code)
	}
	e.expect(r, 409, "VERSION_CONFLICT")
	change["version"] = 2
	r = e.do("PATCH", path, owner, change)
	if e.expect(r, 200, ""); r.obj()["api_spec"].(map[string]any)["title"] != "Shop" {
		t.Fatal(r.body)
	}

	// One at a time for an org, two in all; who doesn't get in is told to come
	// back instead of waiting.
	var orgs [2]uuid.UUID
	var others [2]string
	for i := range orgs {
		orgs[i] = e.f.AddOrg(fmt.Sprintf("Other %d", i))
		e.f.AddMember(orgs[i], e.u[stranger], "security_lead")
		others[i] = "/api/v1/orgs/" + orgs[i].String() + e.targets(e.f.AddProject(orgs[i], "SHOP"))
	}
	release, busy := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	held := func(f func() resp) {
		t.Helper()
		parse <- func() { busy <- struct{}{}; <-release }
		wg.Go(func() { f() })
		select {
		case <-busy:
		case <-time.After(10 * time.Second):
			t.Fatal("another org's description keeps this one out")
		}
	}
	refused := func(f func() resp) {
		t.Helper()
		n, start := calls.Load(), time.Now()
		r := f()
		if e.expect(r, 429, "RATE_LIMITED"); r.header.Get("Retry-After") == "" || time.Since(start) > 10*time.Second || calls.Load() != n {
			t.Fatal(r.header, time.Since(start))
		}
	}
	mine := func() resp { return e.do("POST", e.targets(e.web), owner, body) }
	their := func(i int) func() resp {
		return func() resp { return e.env.call("POST", others[i], stranger, body, nil) }
	}
	held(func() resp { return e.env.do("PATCH", path, owner, change) })
	refused(mine)
	held(their(0))
	refused(their(1))
	e.expect(e.do("GET", path, viewer, nil), 200, "") // the rest goes on
	close(release)
	wg.Wait()
	e.expect(mine(), 201, "")
	e.expect(their(1)(), 201, "")
}

func TestDASTWithoutAKey(t *testing.T) {
	e := newDASTEnv(t, func(c *service.Config) { c.DAST.Keys = nil })
	_, path := e.target(e.web, "shop", "staging")
	e.expect(e.do("POST", path+"/credentials", owner, map[string]any{"actor": "a", "kind": "bearer", "secret": map[string]any{"value": dastSecret}}), 409, "SECRETS_KEY_MISSING")
}

func TestDASTScans(t *testing.T) {
	e := newDASTEnv(t)
	id, path := e.verified(e.web, "shop", "staging")
	e.expect(e.scan(path, viewer, "passive"), 403, "FORBIDDEN")
	e.expect(e.scan(path, admin, "passive"), 403, "FORBIDDEN")
	e.expect(e.scan(path, dev, "everything"), 422, "VALIDATION_FAILED")
	e.expect(e.do("POST", path+"/scans", dev, map[string]any{"profile": "passive", "scenario_keys": []string{"a"}}), 422, "VALIDATION_FAILED")
	e.expect(e.scan(path, dev, "full"), 409, "DAST_NOT_APPROVED")
	r := e.scan(path, dev, "passive")
	e.expect(r, 201, "")
	x := r.obj()
	if x["kind"] != "dast" || x["target"] != "(dast) shop" || x["status"] != "queued" || x["file_name"] != "shop" || x["file_size"] != 0.0 || x["via_token"] != nil {
		t.Fatal(r.body)
	}
	e.expect(e.scan(path, lead, "passive"), 409, "DAST_SCAN_RUNNING")
	if r = e.do("GET", path, viewer, nil); r.obj()["last_scan"].(map[string]any)["profile"] != "passive" {
		t.Fatal(r.body)
	}

	// The kill switch: queued scans are cancelled, none starts.
	for _, who := range []string{owner, dev, viewer} {
		e.expect(e.do("PUT", "/dast/pause", who, map[string]any{"paused": true}), 403, "FORBIDDEN")
	}
	e.expect(e.do("PUT", "/dast/pause", lead, map[string]any{}), 422, "VALIDATION_FAILED")
	if r = e.do("PUT", "/dast/pause", admin, map[string]any{"paused": true}); r.obj()["paused"] != true {
		t.Fatal(r.body)
	}
	if s := e.f.ScanRow(uuid.MustParse(x["id"].(string))); s.Status != "cancelled" || *s.ErrorCode != "DAST_PAUSED" {
		t.Fatalf("%+v", s)
	}
	e.expect(e.scan(path, dev, "passive"), 409, "DAST_PAUSED")
	e.expect(e.do("PUT", "/dast/pause", lead, map[string]any{"paused": true}), 200, "") // no change, no entry
	e.expect(e.do("PUT", "/dast/pause", lead, map[string]any{"paused": false}), 200, "")
	n := 0
	for _, a := range e.actions() {
		if a == "dast.paused" || a == "dast.resumed" {
			n++
		}
	}
	if n != 2 {
		t.Error(e.actions())
	}

	// Scenarios: only approved ones, and never on production.
	e.approve(path, nil)
	e.expect(e.scan(path, dev, "scenario"), 422, "VALIDATION_FAILED")
	e.f.SetDASTScenarios(id, "a", "b")
	e.expect(e.do("POST", path+"/scans", dev, map[string]any{"profile": "scenario", "scenario_keys": []string{"a", "x"}}), 422, "VALIDATION_FAILED")
	r = e.do("POST", path+"/scans", dev, map[string]any{"profile": "scenario", "scenario_keys": []string{"a"}})
	e.expect(r, 201, "")
	if q := e.f.DASTScanRow(uuid.MustParse(r.obj()["id"].(string))); !slices.Equal(q.ScenarioKeys, []string{"a"}) || q.UserID != e.u[dev] {
		t.Fatalf("%+v", q)
	}
	e.expect(e.do("POST", "/scans/"+r.obj()["id"].(string)+"/cancel", dev, nil), 200, "")
	_, prod := e.verified(e.web, "live", "production")
	if r = e.scan(prod, dev, "scenario"); fields(r)["profile"] == nil {
		t.Fatal(r.body)
	}
	if r = e.scan(path, dev, "api"); fields(r)["profile"] == nil { // no API description
		t.Fatal(r.body)
	}
	// Three an hour, per user; refused ones don't count.
	e.expect(e.scan(prod, dev, "passive"), 201, "")
	r = e.scan(path, dev, "passive")
	if e.expect(r, 429, "RATE_LIMITED"); r.header.Get("Retry-After") == "" {
		t.Fatal(r.header)
	}
	e.expect(e.scan(path, owner, "passive"), 201, "")
	// They don't use up the hourly scans of code.
	e.expect(e.env.do("POST", "/projects/"+e.web.String()+"/scans", dev, scanBodyTok()), 201, "")
}

func TestDASTRetest(t *testing.T) {
	e := newDASTEnv(t)
	id, path := e.verified(e.web, "shop", "staging")
	issue := e.f.AddIssue(e.web, "high", "open", nil)
	e.expect(e.do("POST", "/issues/"+issue.String()+"/retest", dev, nil), 409, "CONFLICT") // not a dynamic one
	e.f.SetIssue(issue, func(i *servicetest.IssueRow) { i.Tool, i.Target, i.RuleID = "nuclei", "(dast) shop", "x" })
	e.expect(e.do("POST", "/issues/"+issue.String()+"/retest", viewer, nil), 403, "FORBIDDEN")
	e.expect(e.do("POST", "/issues/"+issue.String()+"/retest", outsider, nil), 404, "NOT_FOUND")
	r := e.do("POST", "/issues/"+issue.String()+"/retest", dev, nil)
	e.expect(r, 201, "")
	q := e.f.DASTScanRow(uuid.MustParse(r.obj()["id"].(string)))
	if tools := r.obj()["tools"].([]any); len(tools) != 1 || tools[0] != "nuclei" || q.TargetID != id || *q.RetestIssueID != issue {
		t.Fatal(r.body)
	}
	if e.do("GET", path, viewer, nil).obj()["open_issues"] != 1.0 {
		t.Error("open issues")
	}
	// A scenario's retest runs that scenario, under the same approval as any.
	e.expect(e.do("POST", "/scans/"+r.obj()["id"].(string)+"/cancel", dev, nil), 200, "")
	e.f.SetIssue(issue, func(i *servicetest.IssueRow) { i.Tool, i.RuleID = "scenario", "biz.discount" })
	e.f.SetDASTScenarios(id, "discount")
	e.expect(e.do("POST", "/issues/"+issue.String()+"/retest", dev, nil), 409, "DAST_NOT_APPROVED")
	e.approve(path, nil)
	e.expect(e.do("POST", "/issues/"+issue.String()+"/retest", dev, nil), 201, "")
}

func TestDASTEndpoints(t *testing.T) {
	e := newDASTEnv(t)
	id, path := e.target(e.web, "shop", "staging")
	e.f.SetDASTEndpoints(id, service.DASTEndpoint{Method: "POST", Path: "/b"}, service.DASTEndpoint{Method: "GET", Path: "/b"}, service.DASTEndpoint{Method: "GET", Path: "/a"})
	r := e.do("GET", path+"/endpoints?limit=2", viewer, nil)
	if e.expect(r, 200, ""); len(r.items()) != 2 || r.obj()["total"] != 3.0 || r.obj()["described_total"] != 0.0 {
		t.Fatal(r.body)
	}
	r = e.do("GET", path+"/endpoints?limit=2&cursor="+r.obj()["next_cursor"].(string), viewer, nil)
	if len(r.items()) != 1 || r.items()[0].(map[string]any)["method"] != "POST" || r.obj()["next_cursor"] != nil {
		t.Fatal(r.body)
	}
	e.expect(e.do("GET", path+"/endpoints?cursor=x", viewer, nil), 422, "VALIDATION_FAILED")
}

// With dast.enabled off everything can be read and nothing changed, but for
// the kill switch.
func TestDASTDisabled(t *testing.T) {
	e := newDASTEnv(t)
	_, path := e.verified(e.web, "shop", "staging")
	issue := e.f.AddIssue(e.web, "high", "open", nil)
	approval := e.approve(path, nil)
	svc := service.New(e.f, e.objects, service.Config{DAST: service.DASTConfig{Verifier: e.v, Keys: testKeys(t)}}, nil)
	svc.SetClock(func() time.Time { return e.f.Now })
	e.h = serverWith(t, nil, svc)
	audited := len(e.f.AuditLog())
	id := uuid.NewString()
	for _, c := range [][3]string{
		{"POST", e.targets(e.web), `{}`}, {"PATCH", path, `{}`}, {"POST", path + "/verify", ``}, {"POST", path + "/approvals", `{}`},
		{"POST", "/dast/approvals/" + approval + "/decision", `{"decision":"revoke"}`}, {"POST", path + "/credentials", `{}`},
		{"PATCH", path + "/credentials/" + id, `{}`}, {"DELETE", path + "/credentials/" + id, ``}, {"POST", path + "/credentials/" + id + "/test", ``},
		{"POST", path + "/scans", `{"profile":"passive"}`}, {"POST", "/issues/" + issue.String() + "/retest", ``},
	} {
		r := e.do(c[0], c[1], lead, c[2])
		if r.code != 409 || r.code_() != "DAST_DISABLED" {
			t.Errorf("%s %s: %d %s", c[0], c[1], r.code, r.body)
		}
	}
	if len(e.f.AuditLog()) != audited || len(e.v.calls) != 0 {
		t.Error("something happened")
	}
	for _, p := range []string{"/dast", "/dast/approvals", e.targets(e.web), path, path + "/versions", path + "/endpoints", path + "/approvals", path + "/credentials"} {
		e.expect(e.do("GET", p, lead, nil), 200, "")
	}
	if e.do("GET", "/dast", viewer, nil).obj()["enabled"] != false {
		t.Error("enabled")
	}
	e.expect(e.do("PUT", "/dast/pause", lead, map[string]any{"paused": true}), 200, "")
}

// Nothing of a target is reachable by someone without its project, from
// another org, or under another project's path.
func TestDASTTenancy(t *testing.T) {
	e := newDASTEnv(t)
	_, hidden := e.verified(e.api, "api", "staging")
	_, path := e.verified(e.web, "shop", "staging")
	id := uuid.NewString()
	calls := func(p string) [][3]string {
		return [][3]string{{"GET", p, ""}, {"PATCH", p, `{"name":"x"}`}, {"POST", p + "/verify", ""}, {"GET", p + "/versions", ""},
			{"GET", p + "/endpoints", ""}, {"GET", p + "/approvals", ""}, {"POST", p + "/approvals", `{}`}, {"GET", p + "/credentials", ""},
			{"POST", p + "/credentials", `{}`}, {"PATCH", p + "/credentials/" + id, `{}`}, {"DELETE", p + "/credentials/" + id, ""},
			{"POST", p + "/credentials/" + id + "/test", ""}, {"POST", p + "/scans", `{"profile":"passive"}`}}
	}
	swapped := strings.Replace(hidden, e.api.String(), e.web.String(), 1)
	for who, paths := range map[string][]string{
		owner:    {hidden, swapped, e.targets(e.web) + "/" + id, e.targets(e.web) + "/x"},
		outsider: {path}, stranger: {path, hidden},
	} {
		for _, p := range paths {
			for _, c := range calls(p) {
				if r := e.do(c[0], c[1], who, c[2]); r.code != 404 {
					t.Errorf("%s: %s %s: %d %s", who, c[0], c[1], r.code, r.body)
				}
			}
		}
	}
	for _, p := range []string{"/dast", "/dast/approvals"} {
		e.expect(e.do("GET", p, stranger, nil), 404, "NOT_FOUND")
	}
	// The same ids under another org are nobody's.
	other := e.f.AddOrg("Other")
	e.f.AddMember(other, e.u[stranger], "security_lead")
	r := e.call("GET", "/api/v1/orgs/"+other.String()+path, stranger, nil, nil)
	e.expect(r, 404, "NOT_FOUND")
}

func TestDASTTokens(t *testing.T) {
	e := newDASTEnv(t, func(c *service.Config) { c.RateLimitPerHour = 50 })
	_, path := e.verified(e.web, "shop", "staging")
	_, hidden := e.verified(e.api, "api", "staging")
	_, run := e.newToken(lead, e.web, "dast:run")
	_, write := e.newToken(lead, e.web, "scan:write")
	_, read := e.newToken(lead, e.web, "issues:read")
	_, mixed := e.newToken(lead, e.web, "dast:run", "issues:read")

	e.expect(e.doTok("GET", e.targets(e.web), run, nil), 200, "")
	e.expect(e.doTok("GET", path, run, nil), 200, "")
	r := e.doTok("POST", path+"/scans", run, map[string]any{"profile": "passive"})
	e.expect(r, 201, "")
	if v := r.obj()["via_token"].(map[string]any); v["name"] != "CI" {
		t.Fatal(r.body)
	}
	dynamic := "/scans/" + r.obj()["id"].(string)
	r = e.doTok("POST", "/projects/"+e.web.String()+"/scans", write, scanBodyTok())
	e.expect(r, 201, "")
	source := "/scans/" + r.obj()["scan"].(map[string]any)["id"].(string)

	for _, p := range []string{"", "/gate"} {
		e.expect(e.doTok("GET", dynamic+p, run, nil), 200, "")
		e.expect(e.doTok("GET", source+p, write, nil), 200, "")
		// Each scope reaches its own kind of scan only.
		e.expect(e.doTok("GET", dynamic+p, write, nil), 403, "TOKEN_SCOPE")
		e.expect(e.doTok("GET", source+p, run, nil), 403, "TOKEN_SCOPE")
		e.expect(e.doTok("GET", source+p, mixed, nil), 403, "TOKEN_SCOPE")
	}
	e.expect(e.doTok("POST", dynamic+"/cancel", write, nil), 403, "TOKEN_SCOPE")
	e.expect(e.doTok("POST", source+"/cancel", run, nil), 403, "TOKEN_SCOPE")
	e.expect(e.doTok("POST", dynamic+"/start", write, nil), 403, "TOKEN_SCOPE")
	for p, status := range map[string]string{dynamic: "queued", source: "pending_upload"} {
		if s := e.f.ScanRow(uuid.MustParse(strings.TrimPrefix(p, "/scans/"))); s.Status != status {
			t.Errorf("a refused token left %s %s", p, s.Status)
		}
	}
	e.expect(e.doTok("POST", path+"/scans", write, map[string]any{"profile": "passive"}), 403, "TOKEN_SCOPE")
	e.expect(e.doTok("POST", path+"/scans", read, map[string]any{"profile": "passive"}), 403, "TOKEN_SCOPE")
	e.expect(e.doTok("GET", path, read, nil), 403, "TOKEN_SCOPE")
	e.expect(e.doTok("GET", dynamic+"/sbom", run, nil), 403, "TOKEN_SCOPE")
	e.expect(e.doTok("POST", dynamic+"/cancel", run, nil), 200, "")
	// Another project's, although the token's owner can see it.
	e.expect(e.doTok("GET", hidden, run, nil), 404, "NOT_FOUND")
	e.expect(e.doTok("POST", hidden+"/scans", run, map[string]any{"profile": "passive"}), 404, "NOT_FOUND")

	// Nothing that decides what is scanned, by whom or whether.
	id := uuid.NewString()
	for _, c := range [][2]string{
		{"GET", "/dast"}, {"PUT", "/dast/pause"}, {"GET", "/dast/approvals"}, {"POST", "/dast/approvals/" + id + "/decision"},
		{"POST", "/issues/" + id + "/retest"}, {"POST", e.targets(e.web)}, {"PATCH", path}, {"POST", path + "/verify"}, {"GET", path + "/versions"},
		{"GET", path + "/endpoints"}, {"GET", path + "/approvals"}, {"POST", path + "/approvals"}, {"GET", path + "/credentials"},
		{"POST", path + "/credentials"}, {"PATCH", path + "/credentials/" + id}, {"DELETE", path + "/credentials/" + id}, {"POST", path + "/credentials/" + id + "/test"},
	} {
		if r := e.doTok(c[0], c[1], run, nil); r.code != 403 || r.code_() != "TOKEN_SCOPE" {
			t.Errorf("%s %s: %d %s", c[0], c[1], r.code, r.body)
		}
	}
}

// Every route of dynamic scans there is, for each kind of token: a new one is
// refused until it is listed here and in tokenRoutes. Refused means before
// anything happens, whatever the token's owner may do.
func TestDASTTokenRoutes(t *testing.T) {
	e := newDASTEnv(t, func(c *service.Config) { c.ParseScenario = servicetest.ParseScenario })
	id, path := e.verified(e.web, "shop", "staging")
	e.approve(path, nil)
	r := e.do("POST", path+"/credentials", lead, map[string]any{"actor": "alice", "kind": "bearer", "config": map[string]any{}, "secret": map[string]any{"value": dastSecret}})
	e.expect(r, 201, "")
	allowed := map[string]bool{
		"GET /projects/:project_id/dast/targets":                   true,
		"GET /projects/:project_id/dast/targets/:target_id":        true,
		"POST /projects/:project_id/dast/targets/:target_id/scans": true,
	}
	const prefix = Prefix + "/orgs/:org_id"
	var routes [][2]string // method, path below the org
	for _, x := range e.h.(*gin.Engine).Routes() {
		if p, ok := strings.CutPrefix(x.Path, prefix); ok && (strings.Contains(p, "/dast") || strings.HasSuffix(p, "/retest")) {
			routes = append(routes, [2]string{x.Method, p})
		}
	}
	for _, part := range []string{"/scenarios/:scenario_id/approve", "/scenarios/drafts", "/scenarios/validate", "/schedules/:schedule_id", "/credentials/:credential_id/test",
		"/approvals/:approval_id/decision", "/dast/pause", "/verify", "/retest"} {
		if !slices.ContainsFunc(routes, func(r [2]string) bool { return strings.HasSuffix(r[1], part) }) {
			t.Fatal("no route", part)
		}
	}
	unknown := regexp.MustCompile(`:[a-z_]+`)
	for _, scope := range []string{"scan:write", "dast:run", "issues:read"} {
		_, tok := e.newToken(lead, e.web, scope)
		audited := len(e.f.AuditLog())
		for _, x := range routes {
			if scope == "dast:run" && allowed[x[0]+" "+x[1]] {
				continue
			}
			p := strings.NewReplacer(":project_id", e.web.String(), ":target_id", id.String()).Replace(x[1])
			p = unknown.ReplaceAllLiteralString(p, uuid.NewString())
			if r := e.doTok(x[0], p, tok, map[string]any{}); r.code != 403 || r.code_() != "TOKEN_SCOPE" {
				t.Errorf("%s: %s %s: %d %s", scope, x[0], x[1], r.code, r.body)
			}
		}
		if n := len(e.f.AuditLog()); n != audited {
			t.Errorf("%s: %d things happened", scope, n-audited)
		}
	}
}

func TestDASTRoles(t *testing.T) {
	e := newDASTEnv(t)
	base := e.targets(e.web)
	for who, code := range map[string]int{admin: 201, lead: 201, owner: 201, dev: 403, viewer: 403, outsider: 404} {
		if r := e.do("POST", base, who, targetBody(strings.Split(who, "@")[0], "staging")); r.code != code {
			t.Errorf("%s: %d %s", who, r.code, r.body)
		}
	}
	e.f.ArchiveProject(e.web)
	e.expect(e.do("POST", base, lead, targetBody("new", "staging")), 409, "PROJECT_ARCHIVED")
}

func TestDASTTargetCap(t *testing.T) {
	e := newDASTEnv(t)
	var last string
	for i := range 100 {
		_, last = e.target(e.web, "t"+string(rune('a'+i/26))+string(rune('a'+i%26)), "ephemeral")
	}
	e.expect(e.do("POST", e.targets(e.web), lead, targetBody("more", "ephemeral")), 409, "CONFLICT")
	e.expect(e.do("PATCH", last, lead, map[string]any{"archived": true}), 200, "")
	e.expect(e.do("POST", e.targets(e.web), lead, targetBody("more", "ephemeral")), 201, "")
	e.expect(e.do("PATCH", last, lead, map[string]any{"archived": false}), 409, "CONFLICT")
}

// A version is large: a page holds few, whatever is asked for.
func TestDASTVersionPage(t *testing.T) {
	e := newDASTEnv(t)
	_, path := e.target(e.web, "shop", "staging")
	for v := 1; v <= 52; v++ {
		e.expect(e.do("PATCH", path, owner, map[string]any{"version": v, "environment": []string{"staging", "ephemeral"}[v%2]}), 200, "")
	}
	if r := e.do("GET", path+"/versions?limit=200", viewer, nil); len(r.items()) != 50 || r.obj()["next_cursor"] == nil {
		t.Errorf("a page of %d versions", len(r.items()))
	}
}
