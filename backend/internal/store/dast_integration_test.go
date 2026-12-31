//go:build integration

package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/notify"
	"github.com/aupv9/warden/backend/internal/secretbox"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/store"
	"github.com/aupv9/warden/backend/internal/webhook"
)

type okVerifier struct{ res verify.Result }

func (v *okVerifier) Check(context.Context, dast.Origin, string, bool) (verify.Result, error) {
	return v.res, nil
}

func dastService(t *testing.T, w *world, keys *secretbox.Keyring) (*service.Service, *okVerifier) {
	t.Helper()
	if keys == nil {
		var err error
		if keys, err = secretbox.Parse("k1:"+newKey(t), ""); err != nil {
			t.Fatal(err)
		}
	}
	v := &okVerifier{res: verify.Result{Method: verify.HTTP}}
	return service.New(w.db, w.objs, service.Config{DAST: service.DASTConfig{Enabled: true, Keys: keys, Verifier: v,
		Caps: dast.Caps{RPS: 50, Connections: 20, Requests: 200000, Minutes: 240}}}, nil), v
}

const dastReason = "the monthly test of the shop before its release"

// dastTarget is a verified target with an approved current version.
func dastTarget(t *testing.T, svc *service.Service, w *world, f orgFixture, key, target string) service.DASTTarget {
	t.Helper()
	owner, lead := w.actor(key+"owner", f.id), w.actor(key+"lead", f.id)
	x := must(svc.CreateDASTTarget(ctx, owner, f.project, service.CreateDASTTargetInput{Key: target, Name: target,
		BaseURL: "https://" + target + ".example.com", Environment: "staging"}))
	must(svc.VerifyDASTTarget(ctx, owner, f.project, x.ID))
	approveDAST(t, svc, owner, lead, f.project, x.ID)
	return must(svc.DASTTarget(ctx, owner, f.project, x.ID))
}

func approveDAST(t *testing.T, svc *service.Service, owner, lead *service.Actor, project, target uuid.UUID) uuid.UUID {
	t.Helper()
	a := must(svc.RequestDASTApproval(ctx, owner, project, target, service.CreateDASTApprovalInput{Version: ptr(must(svc.DASTTarget(ctx, owner, project, target)).Version), Reason: dastReason, ExpiresInDays: 180}))
	must(svc.DecideDASTApproval(ctx, lead, a.ID, service.DASTDecisionInput{Decision: "approve"}))
	return a.ID
}

func TestDASTTargetsAgainstSchema(t *testing.T) {
	w := newWorld(t)
	svc, v := dastService(t, w, nil)
	f := w.org("DTA")
	owner, lead, dev := w.actor("DTAowner", f.id), w.actor("DTAlead", f.id), w.actor("DTAdev", f.id)
	x := must(svc.CreateDASTTarget(ctx, owner, f.project, service.CreateDASTTargetInput{Key: "shop", Name: "Shop",
		BaseURL: "https://shop.example.com", Environment: "production"}))
	if x.Version != 1 || x.Approval != "none" || x.Verification.Verified || x.CreatedBy.Email == "" || x.LastScan != nil || len(x.Actors) != 0 || x.APISpec != nil {
		t.Fatalf("%+v", x)
	}
	if _, err := svc.CreateDASTTarget(ctx, owner, f.project, service.CreateDASTTargetInput{Key: "shop", Name: "x", BaseURL: "https://x.example", Environment: "staging"}); code(err) != "CONFLICT" {
		t.Fatal(err)
	}
	v.res = verify.Result{Error: verify.Blocked}
	if y := must(svc.VerifyDASTTarget(ctx, owner, f.project, x.ID)); y.Verification.Verified || *y.Verification.Error != "blocked" || y.Verification.CheckedAt == nil {
		t.Fatalf("%+v", y.Verification)
	}
	v.res = verify.Result{Method: verify.DNS}
	if y := must(svc.VerifyDASTTarget(ctx, owner, f.project, x.ID)); !y.Verification.Verified || y.Verification.Error != nil || *y.Verification.Method != "dns" {
		t.Fatalf("%+v", y.Verification)
	}

	// A description is kept by a change of something else, and summed up in lists.
	spec := `{"format": "openapi", "title": "Shop API", "operations": [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/b"}]}`
	err := w.db.InOrg(ctx, f.id, func(r service.Repo) error {
		if err := r.InsertDASTVersion(ctx, service.NewDASTVersion{ID: ids.New(), OrgID: f.id, TargetID: x.ID, CreatedBy: owner.UserID,
			Version: 2, Environment: dast.Production, Config: []byte(`{}`), Spec: []byte(spec), At: time.Now()}); err != nil {
			return err
		}
		x.Version = 2
		return r.UpdateDASTTarget(ctx, x, time.Now())
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := x.Config
	cfg.MaxRPS, cfg.AuthCheck = 2, &dast.AuthCheck{Path: "/me", Status: 200}
	x = must(svc.UpdateDASTTarget(ctx, owner, f.project, x.ID, service.UpdateDASTTargetInput{Config: &cfg, Version: ptr(2)}))
	if x.Version != 3 || x.APISpec == nil || x.APISpec.Operations != 2 || x.APISpec.Title != "Shop API" || x.APISpec.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(spec))) || x.Config.MaxRPS != 2 {
		t.Fatalf("%+v", x)
	}
	if _, err := svc.UpdateDASTTarget(ctx, owner, f.project, x.ID, service.UpdateDASTTargetInput{Config: &cfg, Version: ptr(2)}); code(err) != "VERSION_CONFLICT" {
		t.Fatal(err)
	}
	vs := must(svc.DASTVersions(ctx, dev, f.project, x.ID, service.PageParams{Limit: "2"}))
	if len(vs.Items) != 2 || vs.Items[0].Version != 3 || !reflect.DeepEqual(vs.Items[1].APISpec, x.APISpec) || vs.Items[0].Environment != dast.Production || vs.NextCursor == nil {
		t.Fatalf("%+v", vs)
	}
	if vs = must(svc.DASTVersions(ctx, dev, f.project, x.ID, service.PageParams{Cursor: *vs.NextCursor})); len(vs.Items) != 1 || vs.Items[0].APISpec != nil {
		t.Fatalf("%+v", vs)
	}

	// Approvals: of the version that was read.
	window := &dast.Window{Days: []int{1, 2, 3, 4, 5, 6, 7}, Start: "00:00", End: "23:59", Timezone: "UTC"}
	ask := service.CreateDASTApprovalInput{Version: &x.Version, Reason: dastReason, ExpiresInDays: 180, Window: window}
	stale := ask
	stale.Version = ptr(2)
	if _, err := svc.RequestDASTApproval(ctx, owner, f.project, x.ID, stale); code(err) != "VERSION_CONFLICT" {
		t.Fatal(err)
	}
	ap := must(svc.RequestDASTApproval(ctx, owner, f.project, x.ID, ask))
	if ap.Window == nil || !slices.Equal(ap.Window.Days, window.Days) || ap.Version != 3 || !ap.Current || ap.Status != "pending" {
		t.Fatalf("%+v", ap)
	}
	if o := must(svc.DAST(ctx, dev)); o.PendingApprovals != 1 || o.Paused || o.Limits.MaxRPS != 50 {
		t.Fatalf("%+v", o)
	}
	if got := must(svc.DecideDASTApproval(ctx, lead, ap.ID, service.DASTDecisionInput{Decision: "approve"})); got.Status != "approved" || got.DecidedBy.ID != lead.UserID {
		t.Fatalf("%+v", got)
	}
	for status, n := range map[string]int{"": 1, "approved": 1, "pending": 0, "expired": 0, "rejected": 0} {
		if l := must(svc.DASTApprovals(ctx, dev, service.DASTApprovalFilter{Status: status, PageParams: service.PageParams{Limit: "1"}})); len(l.Items) != n {
			t.Errorf("%q: %d", status, len(l.Items))
		}
	}
	if x = must(svc.DASTTarget(ctx, dev, f.project, x.ID)); x.Approval != "approved" || x.ApprovalExpiresAt == nil {
		t.Fatalf("%+v", x)
	}
	// 181 days on, it is over.
	svc.SetClock(func() time.Time { return time.Now().Add(181 * 24 * time.Hour) })
	if x = must(svc.DASTTarget(ctx, dev, f.project, x.ID)); x.Approval != "expired" {
		t.Fatal(x.Approval)
	}
	if l := must(svc.DASTApprovals(ctx, dev, service.DASTApprovalFilter{Status: "expired"})); len(l.Items) != 1 || l.Items[0].Status != "expired" {
		t.Fatalf("%+v", l)
	}
	svc.SetClock(time.Now)
	// The database itself refuses a decision by the requester.
	ap = must(svc.RequestDASTApproval(ctx, lead, f.project, x.ID, ask))
	err = w.db.InOrg(ctx, f.id, func(r service.Repo) error {
		return r.DecideDASTApproval(ctx, service.DASTDecision{ID: ap.ID, Status: "approved", DecidedBy: lead.UserID, At: time.Now()})
	})
	if err == nil {
		t.Fatal("the requester decided")
	}

	// A scan, its row, its job, and the coverage it leaves.
	sc := must(svc.CreateDASTScan(ctx, dev, f.project, x.ID, service.CreateDASTScanInput{Profile: "api"}))
	if sc.Kind != "dast" || sc.Target != "(dast) shop" || sc.Status != "queued" || sc.QueuedAt == nil || sc.FileName != "shop" || !slices.Equal(sc.Tools, dast.ProfileTools(dast.API)) {
		t.Fatalf("%+v", sc)
	}
	var job struct {
		OrgID  uuid.UUID `json:"org_id"`
		ScanID uuid.UUID `json:"scan_id"`
	}
	var raw []byte
	var queue string
	var attempts int
	ownerOne(t, f.id, `SELECT args, queue, max_attempts FROM river_job WHERE kind = 'run_dast' AND args->>'scan_id' = $1`, []any{sc.ID.String()}, &raw, &queue, &attempts)
	if err := json.Unmarshal(raw, &job); err != nil || job.OrgID != f.id || job.ScanID != sc.ID || queue != "dast" || attempts != 1 {
		t.Fatalf("%s %s %d", raw, queue, attempts)
	}
	var version uuid.UUID
	var profile string
	var purged bool
	ownerOne(t, f.id, `SELECT dast_version_id, dast_profile, source_deleted_at IS NOT NULL AND object_key IS NULL FROM scan WHERE id = $1`, []any{sc.ID}, &version, &profile, &purged)
	if version != x.VersionID || profile != "api" || !purged {
		t.Fatal(version, profile, purged)
	}
	if x = must(svc.DASTTarget(ctx, dev, f.project, x.ID)); x.LastScan == nil || x.LastScan.ID != sc.ID || x.LastScan.Profile != dast.API {
		t.Fatalf("%+v", x.LastScan)
	}
	ownerExec(t, f.id, `INSERT INTO dast_endpoint (org_id, target_id, method, path, last_status, requests, last_scan_id)
		SELECT $1, $2, m, p, 200, 3, $3 FROM (VALUES ('GET', '/a'), ('POST', '/a'), ('GET', '/z')) e(m, p)`, f.id, x.ID, sc.ID)
	cov := must(svc.DASTEndpoints(ctx, dev, f.project, x.ID, service.PageParams{Limit: "2"}))
	if cov.Total != 3 || cov.DescribedTotal != 2 || cov.DescribedSeen != 1 || len(cov.Items) != 2 || !cov.Items[0].Described || cov.Items[1].Described {
		t.Fatalf("%+v", cov)
	}
	if cov = must(svc.DASTEndpoints(ctx, dev, f.project, x.ID, service.PageParams{Limit: "2", Cursor: *cov.NextCursor})); len(cov.Items) != 1 || cov.Items[0].Path != "/z" {
		t.Fatalf("%+v", cov)
	}

	// Archiving cancels it; the row stays.
	if x = must(svc.UpdateDASTTarget(ctx, owner, f.project, x.ID, service.UpdateDASTTargetInput{Archived: ptr(true)})); !x.Archived || x.LastScan.Status != "cancelled" {
		t.Fatalf("%+v", x)
	}
	if l := must(svc.DASTTargets(ctx, dev, f.project, "true")); len(l.Items) != 1 {
		t.Fatal(l)
	}
	if _, err := store.VerifyOrgAudit(ctx, w.db, f.id); err != nil {
		t.Fatal(err)
	}
}

func TestDASTCredentialsAgainstSchema(t *testing.T) {
	w := newWorld(t)
	k1, k2 := newKey(t), newKey(t)
	keys := must(secretbox.Parse("k1:"+k1, ""))
	svc, _ := dastService(t, w, keys)
	f := w.org("DCR")
	owner := w.actor("DCRowner", f.id)
	x := dastTarget(t, svc, w, f, "DCR", "shop")
	secret := "s3" + strings.Repeat("Kx", 12)
	add := func(actor string, def bool) service.DASTCredential {
		return must(svc.CreateDASTCredential(ctx, owner, f.project, x.ID, service.CreateDASTCredentialInput{Actor: actor, IsDefault: def,
			Kind: dast.CredHeader, Config: dast.CredentialConfig{HeaderName: "X-Key"}, Secret: dast.CredentialSecret{Value: secret + actor}}))
	}
	a, b := add("alice", false), add("bob", true)
	stored := func(id uuid.UUID) (enc []byte, keyID string, def bool) {
		ownerOne(t, f.id, `SELECT secret_enc, key_id, is_default FROM dast_credential WHERE id = $1`, []any{id}, &enc, &keyID, &def)
		return
	}
	enc, keyID, def := stored(a.ID)
	if def || strings.Contains(string(enc), secret) || keyID != "k1" {
		t.Fatal("stored in clear, or two defaults")
	}
	if s, err := dast.OpenCredential(keys, f.id, a.ID, keyID, enc); err != nil || s.Value != secret+"alice" {
		t.Fatal(err)
	}
	if _, err := dast.OpenCredential(keys, f.id, b.ID, keyID, enc); err == nil {
		t.Fatal("opens as another row")
	}
	// Moving the default keeps the secret and the last outcome; a new secret clears it.
	ownerExec(t, f.id, `UPDATE dast_credential SET last_error = 'auth_failed' WHERE id = $1`, a.ID)
	if c := must(svc.UpdateDASTCredential(ctx, owner, f.project, x.ID, a.ID, service.UpdateDASTCredentialInput{IsDefault: ptr(true)})); !c.IsDefault || c.LastError == nil {
		t.Fatalf("%+v", c)
	}
	if again, _, _ := stored(a.ID); string(again) != string(enc) {
		t.Fatal("the secret changed")
	}
	if c := must(svc.UpdateDASTCredential(ctx, owner, f.project, x.ID, a.ID, service.UpdateDASTCredentialInput{Secret: &dast.CredentialSecret{Value: secret}})); c.LastError != nil {
		t.Fatalf("%+v", c)
	}
	if err := svc.DeleteDASTCredential(ctx, owner, f.project, x.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, def = stored(b.ID); !def {
		t.Fatal("no default left")
	}
	// Two of one actor, or of the default, at once: the target's lock and the
	// indexes leave one.
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			_, err := svc.CreateDASTCredential(ctx, owner, f.project, x.ID, service.CreateDASTCredentialInput{Actor: fmt.Sprintf("c%d", i%3), IsDefault: true,
				Kind: dast.CredBearer, Secret: dast.CredentialSecret{Value: secret}})
			if c := code(err); c != "" && c != "CONFLICT" {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var n, defaults int
	ownerOne(t, f.id, `SELECT count(*), count(*) FILTER (WHERE is_default) FROM dast_credential WHERE target_id = $1`, []any{x.ID}, &n, &defaults)
	if n != 4 || defaults != 1 {
		t.Fatal(n, defaults)
	}

	// The test's job, and the refusal without an auth check.
	if _, err := svc.TestDASTCredential(ctx, owner, f.project, x.ID, b.ID); code(err) != "VALIDATION_FAILED" {
		t.Fatal(err)
	}
	if _, err := svc.CreateDASTScan(ctx, owner, f.project, x.ID, service.CreateDASTScanInput{Profile: "passive"}); code(err) != "VALIDATION_FAILED" {
		t.Fatal(err)
	}
	cfg := x.Config
	cfg.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200}
	must(svc.UpdateDASTTarget(ctx, owner, f.project, x.ID, service.UpdateDASTTargetInput{Config: &cfg,
		Version: ptr(must(svc.DASTTarget(ctx, owner, f.project, x.ID)).Version)}))
	must(svc.TestDASTCredential(ctx, owner, f.project, x.ID, b.ID))
	ownerOne(t, f.id, `SELECT count(*) FROM river_job WHERE kind = 'test_dast_credential' AND queue = 'dast' AND args->>'credential_id' = $1`, []any{b.ID.String()}, &n)
	if n != 1 {
		t.Fatal(n)
	}
	// No secret in the audit log or a job.
	ownerOne(t, f.id, `SELECT (SELECT count(*) FROM audit_log WHERE data::text LIKE '%' || $1 || '%') + (SELECT count(*) FROM river_job WHERE args::text LIKE '%' || $1 || '%')`, []any{secret}, &n)
	if n != 0 {
		t.Fatal("a secret is in the audit log or a job")
	}

	// Rotation: every row moves to the new key, once; a row no key opens is named.
	broken := add("broken", false)
	ownerExec(t, f.id, `UPDATE dast_credential SET key_id = 'gone' WHERE id = $1`, broken.ID)
	next := must(secretbox.Parse("k2:"+k2, "k1:"+k1))
	done, unreadable, err := store.ReencryptDASTCredentials(ctx, w.db, next)
	if err != nil || done < 4 || !slices.Contains(unreadable, broken.ID) {
		t.Fatal(done, unreadable, err)
	}
	enc, keyID, _ = stored(b.ID)
	if s, err := dast.OpenCredential(must(secretbox.Parse("k2:"+k2, "")), f.id, b.ID, keyID, enc); err != nil || keyID != "k2" || s.Value != secret+"bob" {
		t.Fatal(keyID, err)
	}
	if done, _, err = store.ReencryptDASTCredentials(ctx, w.db, next); err != nil || done != 0 {
		t.Fatal(done, err)
	}
}

// Every version, and every approval of one, names whom its scans can sign in
// as. Changing that makes a version, which stops a scan that runs on the last.
func TestDASTCredentialVersionsAgainstSchema(t *testing.T) {
	w := newWorld(t)
	svc, _ := dastService(t, w, nil)
	f := w.org("DCV")
	owner, lead := w.actor("DCVowner", f.id), w.actor("DCVlead", f.id)
	x := dastTarget(t, svc, w, f, "DCV", "shop")
	cfg := x.Config
	cfg.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200}
	must(svc.UpdateDASTTarget(ctx, owner, f.project, x.ID, service.UpdateDASTTargetInput{Config: &cfg, Version: ptr(1)}))
	secret := &dast.CredentialSecret{Value: "s3" + strings.Repeat("Kx", 12)}
	target := func() service.DASTTarget { return must(svc.DASTTarget(ctx, owner, f.project, x.ID)) }
	// running starts a full scan of the approved current version; check asks
	// what the worker asks before and while it runs.
	running := func() uuid.UUID {
		t.Helper()
		ownerExec(t, f.id, `UPDATE scan SET status = 'cancelled', finished_at = now() WHERE org_id = $1 AND kind = 'dast' AND status = 'queued'`, f.id)
		approveDAST(t, svc, owner, lead, f.project, x.ID)
		return must(svc.CreateDASTScan(ctx, owner, f.project, x.ID, service.CreateDASTScanInput{Profile: "full"})).ID
	}
	check := func(scan uuid.UUID, want string) {
		t.Helper()
		err := db.WithOrg(ctx, w.pool, f.id, func(tx pgx.Tx) error {
			_, err := launch.Check(ctx, tx, scan, time.Now())
			return err
		})
		var le *launch.Error
		if want == "" && err != nil || want != "" && (!errors.As(err, &le) || le.Code != want) {
			t.Fatalf("want %q, got %v", want, err)
		}
	}

	bob := must(svc.CreateDASTCredential(ctx, owner, f.project, x.ID, service.CreateDASTCredentialInput{Actor: "bob", IsDefault: true, Kind: dast.CredBearer, Secret: *secret}))
	basic := func(user, password string) func() error {
		return func() error {
			_, err := svc.UpdateDASTCredential(ctx, owner, f.project, x.ID, bob.ID, service.UpdateDASTCredentialInput{Kind: ptr(dast.CredBasic),
				Secret: &dast.CredentialSecret{Username: user, Password: password}})
			return err
		}
	}
	steps := []struct {
		name   string
		fresh  string // whose secret is new
		change func() error
		actors []service.DASTActor
	}{
		{"add", "alice", func() error {
			_, err := svc.CreateDASTCredential(ctx, owner, f.project, x.ID, service.CreateDASTCredentialInput{Actor: "alice", Kind: dast.CredHeader,
				Config: dast.CredentialConfig{HeaderName: "X-Key"}, Secret: *secret})
			return err
		}, []service.DASTActor{{Name: "alice", Kind: "header"}, {Name: "bob", Kind: "bearer", IsDefault: true}}},
		{"token", "bob", func() error {
			_, err := svc.UpdateDASTCredential(ctx, owner, f.project, x.ID, bob.ID, service.UpdateDASTCredentialInput{Secret: secret})
			return err
		}, []service.DASTActor{{Name: "alice", Kind: "header"}, {Name: "bob", Kind: "bearer", IsDefault: true}}},
		{"kind", "bob", basic("bob@shop.example", secret.Value),
			[]service.DASTActor{{Name: "alice", Kind: "header"}, {Name: "bob", Kind: "basic", IsDefault: true, Identity: ptr("bob@shop.example")}}},
		{"password", "bob", basic("bob@shop.example", secret.Value+"2"),
			[]service.DASTActor{{Name: "alice", Kind: "header"}, {Name: "bob", Kind: "basic", IsDefault: true, Identity: ptr("bob@shop.example")}}},
		{"account", "bob", basic("root@shop.example", secret.Value+"2"),
			[]service.DASTActor{{Name: "alice", Kind: "header"}, {Name: "bob", Kind: "basic", IsDefault: true, Identity: ptr("root@shop.example")}}},
		{"delete", "", func() error { return svc.DeleteDASTCredential(ctx, owner, f.project, x.ID, bob.ID) },
			[]service.DASTActor{{Name: "alice", Kind: "header", IsDefault: true}}},
	}
	for _, s := range steps {
		scan, before := running(), target()
		check(scan, "")
		if err := s.change(); err != nil {
			t.Fatal(s.name, err)
		}
		after := target()
		check(scan, dast.ErrNotApproved)
		if after.Version != before.Version+1 || after.Approval == "approved" {
			t.Fatal(s.name, after.Version, after.Approval)
		}
		approveDAST(t, svc, owner, lead, f.project, x.ID)
		check(scan, dast.ErrNotApproved) // the new approval isn't the running scan's
		a := must(svc.DASTTargetApprovals(ctx, owner, f.project, x.ID)).Items[0]
		v := must(svc.DASTVersions(ctx, owner, f.project, x.ID, service.PageParams{})).Items[0]
		// Whose secret is new since the last version, and only theirs.
		for _, l := range [][]service.DASTActor{a.Actors, v.Actors} {
			for i := range l {
				if at := l[i].SecretSetAt; at.T().Before(before.UpdatedAt.T()) == (l[i].Name == s.fresh) {
					t.Fatal(s.name, l[i].Name, at.T(), before.UpdatedAt.T())
				}
				l[i].SecretSetAt = service.Time{}
			}
		}
		if v.Version != after.Version || !reflect.DeepEqual(v.Actors, s.actors) || !reflect.DeepEqual(a.Actors, s.actors) || v.Config.AuthCheck == nil {
			t.Fatalf("%s: %+v %+v", s.name, a.Actors, v)
		}
	}
	// Moving the default, which writes no secret, keeps whose it is.
	bob = must(svc.CreateDASTCredential(ctx, owner, f.project, x.ID, service.CreateDASTCredentialInput{Actor: "bob", Kind: dast.CredBasic,
		Secret: dast.CredentialSecret{Username: "bob", Password: secret.Value}}))
	if c := must(svc.UpdateDASTCredential(ctx, owner, f.project, x.ID, bob.ID, service.UpdateDASTCredentialInput{IsDefault: ptr(true)})); c.Identity == nil || *c.Identity != "bob" {
		t.Fatalf("%+v", c)
	}
	// As many and as long as they may be, they fit the version's row.
	fields := map[string]string{strings.Repeat(`"`, 128): "{username}", strings.Repeat(`\`, 128): "{password}"}
	for i := range 18 {
		fields[strings.Repeat(`"`, 5)+fmt.Sprintf("%02d", i)] = "" // 510 of 512 bytes, with the CSRF field
	}
	user := "alice@" + strings.Repeat(strings.Repeat("a", 63)+".", 7) + "example"
	for i := range 18 {
		must(svc.CreateDASTCredential(ctx, owner, f.project, x.ID, service.CreateDASTCredentialInput{Actor: fmt.Sprintf("a%031d", i), Kind: dast.CredLogin,
			Config: dast.CredentialConfig{Login: &dast.Login{Path: "/" + strings.Repeat(`"`, 511), Format: "form", Fields: fields, CSRFPath: "/", CSRFField: strings.Repeat("<", 128)}},
			Secret: dast.CredentialSecret{Username: user, Password: secret.Value}}))
	}
	if v := must(svc.DASTVersions(ctx, owner, f.project, x.ID, service.PageParams{Limit: "1"})).Items[0]; len(v.Actors) != 20 || v.Actors[0].Identity == nil || len(v.Actors[0].Login.Fields) != 21 {
		t.Fatal(len(v.Actors))
	}
	// The approver of the first version still sees the actors it had: none.
	if all := must(svc.DASTTargetApprovals(ctx, owner, f.project, x.ID)).Items; len(all[len(all)-1].Actors) != 0 {
		t.Fatalf("%+v", all[len(all)-1])
	}
}

// Who can approve hears of a request, who asked hears of the decision, and a
// webhook of both.
func TestDASTApprovalNotifications(t *testing.T) {
	w := newWorld(t)
	svc, _ := dastService(t, w, nil)
	f := w.org("DAN")
	owner := w.actor("DANowner", f.id)
	hook := ids.New()
	ownerExec(t, f.id, `INSERT INTO webhook (id, org_id, kind, name, url_enc, secret_enc, key_id, url_hint, events, project_ids, created_by)
		VALUES ($1, $2, 'generic', 'siem', '\x00', '\x00', 'k1', 'x', $3, $4, $5)`, hook, f.id,
		[]string{notify.DASTApprovalRequested, notify.DASTApprovalDecided}, []uuid.UUID{f.project}, owner.UserID)
	dastTarget(t, svc, w, f, "DAN", "shop")
	d := w.dispatcher(nil)
	d.Webhooks = &webhook.Queue{BaseURL: "https://warden.example", Now: time.Now, Log: d.Log}
	if err := d.DispatchOrg(ctx, f.id); err != nil {
		t.Fatal(err)
	}
	var got, bodies string
	ownerOne(t, f.id, `SELECT string_agg(u.email || ' ' || n.type || ' ' || n.title || ' ' || n.email_state, '|' ORDER BY n.type DESC, u.email)
		FROM notification n JOIN app_user u ON u.id = n.user_id WHERE n.org_id = $1`, []any{f.id}, &got)
	want := w.users["DANlead"].Email + " dast_approval.requested Approval requested for dynamic scans of DAN target shop pending|" +
		w.users["DANowner"].Email + " dast_approval.decided Dynamic scans of DAN target shop: approval approved pending"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	ownerOne(t, f.id, `SELECT string_agg(payload::text, '|' ORDER BY event_id) FROM webhook_delivery WHERE webhook_id = $1`, []any{hook}, &bodies)
	if strings.Count(bodies, `"dast_approval": {`) != 2 || !strings.Contains(bodies, `"decision": null`) || !strings.Contains(bodies, `"decision": "approve"`) ||
		strings.Contains(bodies, dastReason) || strings.Contains(bodies, "example.com") {
		t.Fatal(bodies)
	}
}

func scanCount(t *testing.T, org uuid.UUID, where string) int {
	t.Helper()
	var n int
	// The tests' owner is a superuser: RLS doesn't narrow its queries.
	ownerOne(t, org, `SELECT count(*) FROM scan WHERE org_id = $1 AND kind = 'dast' AND `+where, []any{org}, &n)
	return n
}

// Two starts, or a start and whatever takes the permission away, never leave a
// scan nobody allowed.
func TestDASTRaces(t *testing.T) {
	w := newWorld(t)
	svc, _ := dastService(t, w, nil)
	f := w.org("DRC")
	owner, lead := w.actor("DRCowner", f.id), w.actor("DRClead", f.id)
	x := dastTarget(t, svc, w, f, "DRC", "shop")
	starters := []*service.Actor{owner, lead, w.actor("DRCdev", f.id), w.actor("DRCdev2", f.id)}
	start := func(a *service.Actor) error {
		_, err := svc.CreateDASTScan(ctx, a, f.project, x.ID, service.CreateDASTScanInput{Profile: "full"})
		return err
	}
	allowed := func(t *testing.T, err error, codes ...string) {
		if err != nil && !slices.Contains(codes, code(err)) {
			t.Errorf("start: %v", err)
		}
	}
	const active = `status IN ('queued', 'running')`

	for range 5 {
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for _, a := range starters {
			wg.Go(func() {
				err := start(a)
				allowed(t, err, launch.ErrRunning)
				if err == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if n := scanCount(t, f.id, active); n != 1 || ok != 1 {
			t.Fatalf("%d active scans, %d starts succeeded", n, ok)
		}
		ownerExec(t, f.id, `UPDATE scan SET status = 'completed' WHERE org_id = $1 AND kind = 'dast' AND `+active, f.id)
	}

	for i := range 12 {
		var wg sync.WaitGroup
		wg.Go(func() { allowed(t, start(owner), dast.ErrPaused, dast.ErrNotApproved) })
		switch i % 3 {
		case 0:
			wg.Go(func() { must(svc.SetDASTPaused(ctx, lead, service.DASTPauseInput{Paused: ptr(true)})) })
		case 1:
			approval := must(svc.DASTTargetApprovals(ctx, lead, f.project, x.ID)).Items[0].ID
			wg.Go(func() {
				must(svc.DecideDASTApproval(ctx, lead, approval, service.DASTDecisionInput{Decision: "revoke", Note: ptr("stop it now")}))
			})
		case 2:
			wg.Go(func() {
				if _, _, err := store.SetDASTPaused(ctx, w.db, f.id, true); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n := scanCount(t, f.id, active); n != 0 {
			t.Fatalf("round %d: %d scans survived", i, n)
		}
		if i%3 == 1 {
			approveDAST(t, svc, owner, lead, f.project, x.ID)
		}
		must(svc.SetDASTPaused(ctx, lead, service.DASTPauseInput{Paused: ptr(false)}))
	}

	// A new version between the start and the traffic: the worker's check says no.
	if err := start(owner); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	ownerOne(t, f.id, `SELECT id FROM scan WHERE org_id = $1 AND kind = 'dast' AND `+active, []any{f.id}, &id)
	check := func(now time.Time) (g launch.Grant, err error) {
		err = db.WithOrg(ctx, w.pool, f.id, func(tx pgx.Tx) error {
			var err error
			g, err = launch.Check(ctx, tx, id, now)
			return err
		})
		return g, err
	}
	if g, err := check(time.Now()); err != nil || time.Until(g.Until) < 170*24*time.Hour {
		t.Fatal(g, err)
	}
	refused := func(err error, want string) {
		t.Helper()
		var le *launch.Error
		if !errors.As(err, &le) || le.Code != want {
			t.Fatalf("want %s, got %v", want, err)
		}
	}
	_, err := check(time.Now().Add(181 * 24 * time.Hour))
	refused(err, dast.ErrNotApproved)
	cfg := x.Config
	cfg.MaxRPS = 1
	must(svc.UpdateDASTTarget(ctx, owner, f.project, x.ID, service.UpdateDASTTargetInput{Config: &cfg, Version: ptr(1)}))
	approveDAST(t, svc, owner, lead, f.project, x.ID)
	_, err = check(time.Now())
	refused(err, dast.ErrNotApproved)
	if _, _, err := store.SetDASTPaused(ctx, w.db, f.id, true); err != nil {
		t.Fatal(err)
	}
	_, err = check(time.Now())
	refused(err, dast.ErrPaused)
	id = f.scan // a source scan
	_, err = check(time.Now())
	refused(err, launch.ErrNotFound)
}

func TestDASTRetestAgainstSchema(t *testing.T) {
	w := newWorld(t)
	svc, _ := dastService(t, w, nil)
	f := w.org("DRT")
	x := dastTarget(t, svc, w, f, "DRT", "shop")
	dev := w.actor("DRTdev", f.id)
	issue := w.issue(f, 1, "high", "open", nil, nil)
	if _, err := svc.RetestIssue(ctx, dev, issue); code(err) != "CONFLICT" {
		t.Fatal(err)
	}
	// Found by a full and a passive scan: the passive one is enough.
	for _, p := range []string{"full", "passive"} {
		sc := must(svc.CreateDASTScan(ctx, dev, f.project, x.ID, service.CreateDASTScanInput{Profile: p}))
		ownerExec(t, f.id, `UPDATE scan SET status = 'completed' WHERE id = $1`, sc.ID)
		ownerExec(t, f.id, `INSERT INTO occurrence (org_id, issue_id, scan_id, raw) VALUES ($1, $2, $3, '{}')`, f.id, issue, sc.ID)
	}
	ownerExec(t, f.id, `UPDATE issue SET tool = 'zap', target = '(dast) shop', http_method = 'GET', http_path = '/', http_url_count = 1, confidence = 'high' WHERE id = $1`, issue)
	sc := must(svc.RetestIssue(ctx, dev, issue))
	var profile string
	var of uuid.UUID
	ownerOne(t, f.id, `SELECT dast_profile, dast_retest_issue_id FROM scan WHERE id = $1`, []any{sc.ID}, &profile, &of)
	if profile != "passive" || of != issue || !slices.Equal(sc.Tools, []string{"zap"}) {
		t.Fatal(profile, of, sc.Tools)
	}
	if x = must(svc.DASTTarget(ctx, dev, f.project, x.ID)); x.OpenIssues != 1 {
		t.Fatal(x.OpenIssues)
	}
	// Another target's issue can't be used to start a scan of this one.
	ownerExec(t, f.id, `UPDATE scan SET status = 'completed' WHERE id = $1`, sc.ID)
	ownerExec(t, f.id, `UPDATE issue SET target = '(dast) blog' WHERE id = $1`, issue)
	err := db.WithOrg(ctx, w.pool, f.id, func(tx pgx.Tx) error {
		_, err := launch.Create(ctx, tx, launch.Request{OrgID: f.id, TargetID: x.ID, Profile: dast.Passive, UserID: dev.UserID, RetestIssueID: &issue, Now: time.Now()})
		return err
	})
	if err == nil || err.Error() != launch.ErrNotFound {
		t.Fatal(err)
	}
}

// Every dast_* table is invisible to and unwritable by another org, and the
// app can't rewrite what an approval was given for.
func TestDASTIsolationAndGrants(t *testing.T) {
	w := newWorld(t)
	svc, _ := dastService(t, w, nil)
	a, b := w.org("DIA"), w.org("DIB")
	x := dastTarget(t, svc, w, a, "DIA", "shop")
	owner, intruder := w.actor("DIAowner", a.id), w.actor("DIBlead", b.id)
	c := must(svc.CreateDASTCredential(ctx, owner, a.project, x.ID, service.CreateDASTCredentialInput{Actor: "bot", Kind: dast.CredBearer,
		Secret: dast.CredentialSecret{Value: strings.Repeat("k", 20)}}))
	scenario := ids.New()
	ownerExec(t, a.id, `INSERT INTO dast_schedule (id, org_id, target_id, profile, weekdays, time_of_day, timezone, next_run_at, created_by)
		VALUES ($1, $2, $3, 'passive', '{1}', '10:00', 'UTC', now(), $4)`, ids.New(), a.id, x.ID, owner.UserID)
	ownerExec(t, a.id, `INSERT INTO dast_scenario (id, org_id, target_id, key, title, severity, created_by) VALUES ($1, $2, $3, 'pay', 'Pay', 'high', $4)`, scenario, a.id, x.ID, owner.UserID)
	ownerExec(t, a.id, `INSERT INTO dast_scenario_version (id, org_id, scenario_id, version, body, sha256, created_by) VALUES ($1, $2, $3, 1, 'x', repeat('0', 64), $4)`, ids.New(), a.id, scenario, owner.UserID)
	ownerExec(t, a.id, `INSERT INTO dast_endpoint (org_id, target_id, method, path, last_status, requests, last_scan_id) VALUES ($1, $2, 'GET', '/', 200, 1, $3)`, a.id, x.ID, a.scan)

	var tables []string
	var raw string
	ownerOne(t, a.id, `SELECT string_agg(tablename, ',') FROM pg_tables WHERE schemaname = 'public' AND tablename LIKE 'dast\_%'`, nil, &raw)
	if tables = strings.Split(raw, ","); len(tables) != 8 {
		t.Fatalf("tables this test doesn't know: %v", tables)
	}
	count := func(org uuid.UUID, table string) (n int) {
		t.Helper()
		if err := db.WithOrg(ctx, w.pool, org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n)
		}); err != nil {
			t.Fatal(table, err)
		}
		return n
	}
	rows := map[string]int{"dast_target_version": 2} // adding the credential made one
	for _, table := range tables {
		if own, other, none := count(a.id, table), count(b.id, table), count(uuid.Nil, table); own != max(rows[table], 1) || other != 0 || none != 0 {
			t.Errorf("%s: own %d, other org %d, no org %d", table, own, other, none)
		}
		// Writing a row that says it is A's, from B.
		err := db.WithOrg(ctx, w.pool, b.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO `+table+` SELECT (jsonb_populate_record(NULL::`+table+`, $1)).*`, []byte(fmt.Sprintf(`{"org_id": %q}`, a.id)))
			return err
		})
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Errorf("%s: insert into another org: %v", table, err)
		}
	}

	// The service, asked by the other org with real ids.
	for name, call := range map[string]func() error{
		"target":  func() error { _, err := svc.DASTTarget(ctx, intruder, a.project, x.ID); return err },
		"swapped": func() error { _, err := svc.DASTTarget(ctx, intruder, b.project, x.ID); return err },
		"creds":   func() error { _, err := svc.DASTCredentials(ctx, intruder, b.project, x.ID); return err },
		"delete":  func() error { return svc.DeleteDASTCredential(ctx, intruder, b.project, x.ID, c.ID) },
		"verify":  func() error { _, err := svc.VerifyDASTTarget(ctx, intruder, b.project, x.ID); return err },
		"approval": func() error {
			_, err := svc.RequestDASTApproval(ctx, intruder, b.project, x.ID, service.CreateDASTApprovalInput{Version: &x.Version, Reason: dastReason, ExpiresInDays: 1})
			return err
		},
		"scan": func() error {
			_, err := svc.CreateDASTScan(ctx, intruder, b.project, x.ID, service.CreateDASTScanInput{Profile: "passive"})
			return err
		},
	} {
		if err := call(); code(err) != "NOT_FOUND" {
			t.Errorf("%s: %v", name, err)
		}
	}
	approval := must(svc.DASTTargetApprovals(ctx, owner, a.project, x.ID)).Items[0].ID
	if _, err := svc.DecideDASTApproval(ctx, intruder, approval, service.DASTDecisionInput{Decision: "revoke", Note: ptr("x")}); code(err) != "NOT_FOUND" {
		t.Error(err)
	}
	err := db.WithOrg(ctx, w.pool, b.id, func(tx pgx.Tx) error {
		_, err := launch.Create(ctx, tx, launch.Request{OrgID: b.id, TargetID: x.ID, Profile: dast.Passive, UserID: intruder.UserID, Now: time.Now()})
		return err
	})
	if err == nil || err.Error() != launch.ErrNotFound {
		t.Error(err)
	}
	// B's switch and cancellation don't reach A's scans.
	cfg := x.Config
	cfg.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200}
	must(svc.UpdateDASTTarget(ctx, owner, a.project, x.ID, service.UpdateDASTTargetInput{Config: &cfg, Version: ptr(2)}))
	must(svc.CreateDASTScan(ctx, owner, a.project, x.ID, service.CreateDASTScanInput{Profile: "passive"}))
	must(svc.SetDASTPaused(ctx, intruder, service.DASTPauseInput{Paused: ptr(true)}))
	if n := scanCount(t, a.id, `status = 'queued'`); n != 1 {
		t.Error("another org's pause cancelled the scan")
	}

	for _, sql := range []string{
		`UPDATE dast_target SET base_url = 'https://bank.example'`, `UPDATE dast_target SET verification_token = 'x'`, `UPDATE dast_target SET project_id = project_id`,
		`DELETE FROM dast_target`, `UPDATE dast_target_version SET config = '{}'`, `DELETE FROM dast_target_version`,
		`UPDATE dast_approval SET expires_at = now()`, `UPDATE dast_approval SET version_id = version_id`, `UPDATE dast_approval SET scan_window = NULL`,
		`UPDATE dast_approval SET requested_by = requested_by`, `DELETE FROM dast_approval`, `UPDATE dast_credential SET target_id = target_id`,
		`UPDATE dast_credential SET actor = 'x'`,
	} {
		err := db.WithOrg(ctx, w.pool, a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql); return err })
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Errorf("%s: %v", sql, err)
		}
	}
}

func TestOperatorDASTPause(t *testing.T) {
	w := newWorld(t)
	svc, _ := dastService(t, w, nil)
	a, b := w.org("DOA"), w.org("DOB")
	for _, o := range []struct {
		f   orgFixture
		key string
	}{{a, "DOA"}, {b, "DOB"}} {
		x := dastTarget(t, svc, w, o.f, o.key, "shop")
		must(svc.CreateDASTScan(ctx, w.actor(o.key+"dev", o.f.id), o.f.project, x.ID, service.CreateDASTScanInput{Profile: "passive"}))
	}
	if _, _, err := store.SetDASTPaused(ctx, w.db, uuid.New(), true); err == nil {
		t.Error("an unknown org was paused")
	}
	if changed, cancelled, err := store.SetDASTPaused(ctx, w.db, a.id, true); err != nil || changed != 1 || cancelled != 1 {
		t.Fatal(changed, cancelled, err)
	}
	if scanCount(t, b.id, `status = 'queued'`) != 1 {
		t.Fatal("the other org's scan was cancelled")
	}
	if _, cancelled, err := store.SetDASTPaused(ctx, w.db, uuid.Nil, true); err != nil || cancelled < 1 {
		t.Fatal(cancelled, err)
	}
	if !must(svc.DAST(ctx, w.actor("DOBdev", b.id))).Paused || scanCount(t, b.id, `status = 'queued'`) != 0 {
		t.Fatal("not paused")
	}
	var n int
	ownerOne(t, a.id, `SELECT count(*) FROM audit_log WHERE org_id = $1 AND action = 'dast.paused' AND actor_id IS NULL AND data->>'via' = 'warden-admin'`, []any{a.id}, &n)
	if n != 1 {
		t.Fatal(n)
	}
	if _, _, err := store.SetDASTPaused(ctx, w.db, uuid.Nil, false); err != nil {
		t.Fatal(err)
	}
}
