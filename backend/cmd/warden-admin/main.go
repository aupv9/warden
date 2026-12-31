// warden-admin is the operator CLI.
//
//	warden-admin org create --name "Acme" --admin you@example.com
//	warden-admin org set-role --org <org id> --email them@example.com --role org_admin
//	warden-admin org add-member --org <org id> --email them@example.com --role member
//	warden-admin user relink --email them@example.com --sub <new subject>
//	warden-admin user relink --email them@example.com --next-sign-in [--within 24h]
//	warden-admin audit verify --org <org id>
//	warden-admin secrets rotate
//	warden-admin dast pause --all | --org <org id>
//	warden-admin dast resume --all | --org <org id>
//
// org set-role and org add-member are the break-glass paths when nobody who can
// manage members can sign in (for example, an admin lost their second factor,
// or the org just moved to another identity provider). They are audited with no
// actor and data.via = "warden-admin".
//
// user relink moves an account to a new identity-provider subject: either a
// subject the operator knows (the refused sign-in logs it), or the next sign-in
// with the same verified email within a window (default 24h, at most 7 days).
//
// secrets rotate re-encrypts every webhook URL and signing secret, every
// registry password and every dynamic scan credential, under the active
// secrets.key, so a key moved to secrets.old_keys can then be removed.
// Run it with the new key active and the old one in old_keys.
//
// dast pause is the operator's kill switch for dynamic scans, the same one an
// org has: queued ones are cancelled, running ones stop within seconds, none
// starts until dast resume or until someone in the org resumes them. To keep
// them off, set dast.enabled to false.
//
// It connects with the runtime DSN (WARDEN_DATABASE__DSN, role warden_app), not
// the schema owner's: organization, org_member and app_user have no RLS and the
// app role may insert into them, and audit_log is append-only for it, which is
// all these commands need. The README's invariant is that only warden-migrate
// uses the owner role, and creating an org needs no DDL or RLS bypass.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/store"
)

const usage = `usage:
  warden-admin org create --name NAME --admin EMAIL
  warden-admin org set-role --org ORG_ID --email EMAIL --role org_admin|security_lead|member
  warden-admin org add-member --org ORG_ID --email EMAIL --role org_admin|security_lead|member
  warden-admin user relink --email EMAIL --sub NEW_SUBJECT
  warden-admin user relink --email EMAIL --next-sign-in [--within 24h]
  warden-admin audit verify --org ORG_ID
  warden-admin secrets rotate
  warden-admin dast pause --all | --org ORG_ID
  warden-admin dast resume --all | --org ORG_ID`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	switch args[0] + " " + args[1] {
	case "org create":
		fs := flag.NewFlagSet("org create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "", "organization name")
		admin := fs.String("admin", "", "email of the first org_admin (must have signed in once)")
		if err := fs.Parse(args[2:]); err != nil || *name == "" || *admin == "" {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		d, closeDB, err := open(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer closeDB()
		id, err := store.CreateOrg(ctx, d, *name, *admin)
		if errors.Is(err, store.ErrAdminNotFound) {
			fmt.Fprintf(stderr, "%s: %v (ask them to sign in to the web UI first)\n", *admin, err)
			return 1
		}
		if err != nil {
			fmt.Fprintln(stderr, "create org:", err)
			return 1
		}
		fmt.Fprintf(stdout, "created organization %q: %s\n", *name, id)
		return 0
	case "org set-role":
		fs := flag.NewFlagSet("org set-role", flag.ContinueOnError)
		fs.SetOutput(stderr)
		org := fs.String("org", "", "organization id")
		email := fs.String("email", "", "member's email")
		role := fs.String("role", "", "org_admin, security_lead or member")
		if err := fs.Parse(args[2:]); err != nil || *email == "" || !validRole(*role) {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		id, err := uuid.Parse(*org)
		if err != nil {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		d, closeDB, err := open(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer closeDB()
		from, err := store.SetOrgRole(ctx, d, id, *email, rbac.Role(*role))
		if err != nil {
			fmt.Fprintf(stderr, "set role of %s in %s: %v\n", *email, id, err)
			return 1
		}
		if from == rbac.Role(*role) {
			fmt.Fprintf(stdout, "%s is already %s in %s; nothing changed\n", *email, *role, id)
			return 0
		}
		fmt.Fprintf(stdout, "%s: %s -> %s in %s (audited)\n", *email, from, *role, id)
		return 0
	case "org add-member":
		fs := flag.NewFlagSet("org add-member", flag.ContinueOnError)
		fs.SetOutput(stderr)
		org := fs.String("org", "", "organization id")
		email := fs.String("email", "", "user's email (must have signed in once)")
		role := fs.String("role", "", "org_admin, security_lead or member")
		if err := fs.Parse(args[2:]); err != nil || *email == "" || !validRole(*role) {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		id, err := uuid.Parse(*org)
		if err != nil {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		d, closeDB, err := open(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer closeDB()
		if err := store.AddOrgMember(ctx, d, id, *email, rbac.Role(*role)); errors.Is(err, store.ErrAdminNotFound) {
			fmt.Fprintf(stderr, "%s: %v (ask them to sign in to the web UI first)\n", *email, err)
			return 1
		} else if err != nil {
			fmt.Fprintf(stderr, "add %s to %s: %v\n", *email, id, err)
			return 1
		}
		fmt.Fprintf(stdout, "added %s to %s as %s (audited)\n", *email, id, *role)
		return 0
	case "user relink":
		fs := flag.NewFlagSet("user relink", flag.ContinueOnError)
		fs.SetOutput(stderr)
		email := fs.String("email", "", "account's email")
		sub := fs.String("sub", "", "the account's subject at the new identity provider")
		next := fs.Bool("next-sign-in", false, "let the next sign-in with this verified email take over the account")
		within := fs.Duration("within", 24*time.Hour, "with --next-sign-in: how long the window stays open (max 168h)")
		if err := fs.Parse(args[2:]); err != nil || *email == "" || (*sub == "") == !*next {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		d, closeDB, err := open(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer closeDB()
		if *next {
			until, err := store.AllowRelink(ctx, d, *email, *within)
			if err != nil {
				fmt.Fprintf(stderr, "relink %s: %v\n", *email, err)
				return 1
			}
			fmt.Fprintf(stdout, "%s: the next sign-in with this verified email takes over the account, until %s (audited)\n",
				*email, until.Format(time.RFC3339))
			return 0
		}
		if err := store.RelinkUser(ctx, d, *email, *sub); err != nil {
			fmt.Fprintf(stderr, "relink %s: %v\n", *email, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s now signs in with the new subject (audited)\n", *email)
		return 0
	case "audit verify":
		fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		org := fs.String("org", "", "organization id")
		if err := fs.Parse(args[2:]); err != nil {
			return 2
		}
		id, err := uuid.Parse(*org)
		if err != nil {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		d, closeDB, err := open(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer closeDB()
		n, err := store.VerifyOrgAudit(ctx, d, id)
		if err != nil {
			fmt.Fprintf(stderr, "audit log of %s: %v (after %d good entries)\n", id, err, n)
			return 1
		}
		fmt.Fprintf(stdout, "audit log of %s: %d entries, chain intact\n", id, n)
		return 0
	case "secrets rotate":
		if len(args) != 2 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		keys, err := cfg.Keyring()
		if err != nil || !keys.Available() {
			fmt.Fprintln(stderr, "secrets rotate needs WARDEN_SECRETS__KEY (the new key) and WARDEN_SECRETS__OLD_KEYS (the old ones)")
			return 1
		}
		d, closeDB, err := open(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer closeDB()
		n, unreadable, err := store.ReencryptWebhooks(ctx, d, keys)
		if err != nil {
			fmt.Fprintf(stderr, "re-encrypt webhooks: %v (%d done)\n", err, n)
			return 1
		}
		fmt.Fprintf(stdout, "re-encrypted %d webhooks under key %q (audited)\n", n, keys.ActiveID())
		rn, regUnreadable, err := store.ReencryptRegistryCredentials(ctx, d, keys)
		if err != nil {
			fmt.Fprintf(stderr, "re-encrypt registry credentials: %v (%d done)\n", err, rn)
			return 1
		}
		fmt.Fprintf(stdout, "re-encrypted %d registry credentials under key %q (audited)\n", rn, keys.ActiveID())
		dn, dastUnreadable, err := store.ReencryptDASTCredentials(ctx, d, keys)
		if err != nil {
			fmt.Fprintf(stderr, "re-encrypt dynamic scan credentials: %v (%d done)\n", err, dn)
			return 1
		}
		fmt.Fprintf(stdout, "re-encrypted %d dynamic scan credentials under key %q (audited)\n", dn, keys.ActiveID())
		status := 0
		if len(dastUnreadable) > 0 {
			fmt.Fprintf(stderr, "%d dynamic scan credentials are sealed under a key that isn't configured; they stay unreadable until given a new secret: %v\n",
				len(dastUnreadable), dastUnreadable)
			status = 1
		}
		if len(unreadable) > 0 {
			fmt.Fprintf(stderr, "%d webhooks are sealed under a key that isn't configured; they stay unreadable until edited or recreated: %v\n",
				len(unreadable), unreadable)
			status = 1
		}
		if len(regUnreadable) > 0 {
			fmt.Fprintf(stderr, "%d registry credentials are sealed under a key that isn't configured; they stay unreadable until given a new password: %v\n",
				len(regUnreadable), regUnreadable)
			status = 1
		}
		return status
	case "dast pause", "dast resume":
		return dastPause(ctx, args[1] == "pause", args[2:], stdout, stderr)
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

func dastPause(ctx context.Context, pause bool, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dast", flag.ContinueOnError)
	fs.SetOutput(stderr)
	all := fs.Bool("all", false, "every organization")
	org := fs.String("org", "", "organization id")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	id := uuid.Nil // every org
	if *org != "" {
		var err error
		if id, err = uuid.Parse(*org); err != nil || id == uuid.Nil {
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}
	if *all == (*org != "") || fs.NArg() > 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	d, closeDB, err := open(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer closeDB()
	changed, cancelled, err := store.SetDASTPaused(ctx, d, id, pause)
	if pause {
		fmt.Fprintf(stdout, "paused dynamic scans of %d organizations and cancelled %d queued ones; running ones stop within seconds (audited)\n", changed, cancelled)
	} else {
		fmt.Fprintf(stdout, "resumed dynamic scans of %d organizations (audited)\n", changed)
	}
	if err != nil {
		fmt.Fprintf(stderr, "not every organization was changed: %v\n", err)
		return 1
	}
	return 0
}

func validRole(r string) bool {
	switch rbac.Role(r) {
	case rbac.OrgAdmin, rbac.SecurityLead, rbac.Member:
		return true
	}
	return false
}

func open(ctx context.Context) (*store.DB, func(), error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	pool, err := db.Connect(ctx, &cfg.AppConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	return store.New(pool, nil), pool.Close, nil
}
