// warden-api serves the REST API. `warden-api -healthcheck` probes a running
// instance (the container image has no shell or curl).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	cgauth "github.com/aupv9/common-go/auth"
	"github.com/aupv9/common-go/transport/httpserver"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"go.uber.org/fx"

	"github.com/aupv9/warden/backend/internal/api"
	"github.com/aupv9/warden/backend/internal/app"
	"github.com/aupv9/warden/backend/internal/auth"
	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/dast/own"
	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/registry"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/storage"
	"github.com/aupv9/warden/backend/internal/store"
	"github.com/aupv9/warden/backend/internal/webhook"
	"github.com/aupv9/warden/backend/internal/webui"
	"github.com/aupv9/warden/backend/internal/worker"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "GET /healthz on the configured port and exit 0 if healthy")
	flag.Parse()
	cfg, err := config.LoadServer()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *healthcheck {
		os.Exit(probe(cfg.Server.Port))
	}
	fx.New(appOptions(cfg)).Run()
}

// appOptions is the API's dependency graph.
func appOptions(cfg *config.Config) fx.Option {
	return fx.Options(
		app.Core(cfg),
		db.Module,
		httpserver.Module(api.ServerOptions()...),
		fx.Provide(func(c *config.Config) *auth.JWKS {
			return auth.NewJWKS(c.OIDC.Issuer, c.OIDC.JWKSURL, c.OIDC.JWKSCache, c.OIDC.Algorithms)
		}),
		fx.Provide(func(c *config.Config, keys *auth.JWKS) cgauth.Verifier {
			v := auth.NewVerifier(c.OIDC.Issuer, c.OIDC.Audience, keys)
			v.Algs = c.OIDC.Algorithms
			v.MFA = auth.MFAPolicy{AMR: c.OIDC.MFAAMR, ACR: c.OIDC.MFAACR}
			return v
		}),
		// Insert-only River client: the API enqueues scans, workers run them.
		fx.Provide(func(pool *pgxpool.Pool) (*river.Client[pgx.Tx], error) {
			return worker.NewClient(pool, worker.Options{})
		}),
		fx.Provide(func(c *config.Config) (*storage.Client, error) {
			return storage.New(storage.FromSection(c.Storage))
		}),
		fx.Provide(func(client *storage.Client) api.ObjectStore { return objectStore{client} }),
		fx.Provide(func(c *config.Config, pool *pgxpool.Pool, jobs *river.Client[pgx.Tx], objects api.ObjectStore, keys *auth.JWKS, log *slog.Logger) *service.Service {
			sc := ServiceConfig(c, log)
			sc.SignIn.KeyStatus = func() service.KeyStatus {
				st := keys.Status()
				return service.KeyStatus{Count: st.Count, FetchedAt: st.FetchedAt, Err: st.Err}
			}
			return service.New(store.New(pool, jobs), objects, sc, log)
		}),
		fx.Invoke(func(lc fx.Lifecycle, e *gin.Engine, v cgauth.Verifier, svc *service.Service, c *config.Config,
			objects *storage.Client, keys *auth.JWKS, log *slog.Logger) error {
			dist := webui.Embedded()
			opts, err := webOptions(c, objects, keys.BrowserEndpoints, dist)
			if err != nil {
				return err
			}
			api.Register(e, v, svc, opts...)
			if dist != nil {
				// Read discovery now, so the UI's CSP names the provider's token
				// endpoint before the first sign-in. In the background: an
				// unreachable provider must not stop the API from starting
				// (the CSP falls back to the issuer's origin until it answers).
				lc.Append(fx.StartHook(func() {
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer cancel()
						if err := keys.Warm(ctx); err != nil {
							log.Warn("OIDC discovery for the web UI failed; retried on the next token", slog.String("status", keys.Status().Err))
						}
					}()
				}))
			}
			return nil
		}),
	)
}

// webOptions are the web UI's sign-in settings, and the UI itself when this
// binary bundles one (built with -tags webui). Its CSP allows the issuer, the
// endpoints its discovery document names (read on each response, so it
// follows the key cache's refreshes), and the origin presigned URLs point at.
func webOptions(c *config.Config, objects *storage.Client, endpoints func() auth.BrowserEndpoints, dist fs.FS) ([]api.Option, error) {
	wc := api.WebConfig{Issuer: c.OIDC.Issuer, ClientID: c.Web.OIDCClientID, Scope: c.Web.OIDCScope}
	if c.Web.OIDCAudience != "" {
		aud := c.Web.OIDCAudience
		wc.Audience = &aud
	}
	opts := []api.Option{api.WithWebConfig(wc)}
	if dist == nil {
		return opts, nil
	}
	storageOrigin, err := objects.PublicOrigin(context.Background())
	if err != nil {
		return nil, err
	}
	base := webui.Policy{Issuer: c.OIDC.Issuer, Storage: storageOrigin}
	// Issuer and storage are checked once, here: a bad value stops startup.
	fallback, err := base.CSP()
	if err != nil {
		return nil, fmt.Errorf("web UI: %w", err)
	}
	csp := func() string {
		p := base
		e := endpoints()
		p.Authorization, p.Token, p.UserInfo, p.EndSession = e.Authorization, e.Token, e.UserInfo, e.EndSession
		if s, err := p.CSP(); err == nil {
			return s
		}
		return fallback
	}
	ui, err := webui.New(dist, csp)
	if err != nil {
		return nil, err
	}
	return append(opts, api.WithUI(ui)), nil
}

// ServiceConfig maps the configuration to the service's settings.
func ServiceConfig(c *config.Config, log *slog.Logger) service.Config {
	keys, _ := c.Keyring() // validated by config.Load
	dynamic := service.DASTConfig{Enabled: c.DAST.Enabled, Caps: c.DASTCaps(), RateLimitPerHour: c.DAST.RateLimitPerHour, Keys: keys}
	// Also validated by config.Load; without its deny list nothing is dialled.
	if addresses, err := c.DASTAddresses(); err == nil {
		dynamic.Verifier = &own.Verifier{Own: own.New(c, log), Address: addresses, Resolvers: c.DAST.Resolvers}
	}
	return service.Config{
		DAST: dynamic,
		Webhooks: service.WebhookConfig{Keys: keys,
			Checker: &webhook.Checker{Policy: webhook.Policy{AllowHosts: c.Webhook.AllowHosts}}},
		// Checker is the guarded client pulls go through (registry.allow_hosts).
		Registries: service.RegistryConfig{Keys: keys, AllowHosts: c.Registry.AllowHosts,
			Checker: registry.NewClient(registry.Options{AllowHosts: c.Registry.AllowHosts})},
		UploadMaxBytes:        int64(c.Scan.UploadMaxMB) << 20,
		ImageUploadMaxBytes:   int64(c.Scan.ImageUploadMaxMB) << 20,
		HistoryUploadMaxBytes: int64(c.Scan.HistoryUploadMaxMB) << 20,
		ImportMaxBytes:        int64(c.Scan.ImportMaxMB) << 20,
		RateLimitPerHour:      c.Scan.RateLimitPerHour,
		UploadURLTTL:          15 * time.Minute,
		RequireMFARoles:       roles(c.OIDC.RequireMFARoles),
		SignIn: service.SignInConfig{
			Issuer: c.OIDC.Issuer, Audience: c.OIDC.Audience, Algorithms: c.OIDC.Algorithms,
			KeysURL: c.OIDC.JWKSURL, ConsoleURL: c.OIDC.ConsoleURL, MFAAMR: c.OIDC.MFAAMR, MFAACR: c.OIDC.MFAACR,
		},
		Limits: service.Limits{
			UploadMaxMB: c.Scan.UploadMaxMB, UnzipMaxMB: c.Scan.UnzipMaxMB, UnzipMaxFiles: c.Scan.UnzipMaxFiles,
			ScanTimeoutMinutes: int(c.Scan.Timeout / time.Minute), ScansPerHour: c.Scan.RateLimitPerHour,
			ImageUploadMaxMB:   c.Scan.ImageUploadMaxMB,
			HistoryUploadMaxMB: c.Scan.HistoryUploadMaxMB, HistoryMaxCommits: c.Scan.HistoryMaxCommits,
		},
	}
}

func roles(names []string) []rbac.Role {
	out := make([]rbac.Role, 0, len(names))
	for _, n := range names {
		out = append(out, rbac.Role(n))
	}
	return out
}

// objectStore adapts the S3 client to the service's ObjectStore, which has its
// own not-found sentinel so the service doesn't depend on the storage package.
type objectStore struct{ *storage.Client }

func (o objectStore) Head(ctx context.Context, key string) (int64, error) {
	size, err := o.Client.Head(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return 0, service.ErrObjectNotFound
	}
	return size, err
}

func probe(port int) int {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
