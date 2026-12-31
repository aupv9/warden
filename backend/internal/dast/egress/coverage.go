package egress

import (
	"cmp"
	"hash/maphash"
	"slices"
	"sync"

	"github.com/aupv9/warden/backend/internal/dast"
)

// coverage aggregates what was requested into endpoints, per client.
type coverage struct {
	mu      sync.Mutex
	m       map[endpointKey]*dast.Endpoint
	bytes   int
	seed    maphash.Seed
	over    map[uint64]struct{} // endpoints dropped, as hashes
	dropped int64
}

type endpointKey struct{ client, method, path string }

const (
	// maxPathBytes keeps the report well inside dast.MaxMessage.
	maxPathBytes = 8 << 20
	maxOver      = 200_000
)

func newCoverage() *coverage {
	return &coverage{m: map[endpointKey]*dast.Endpoint{}, seed: maphash.MakeSeed(), over: map[uint64]struct{}{}}
}

func normal(status int) bool {
	return status > 0 && status < 500 && !slices.Contains([]int{401, 403, 404, 405, 429}, status)
}

func (c *coverage) add(k endpointKey, status int, isNormal bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[k]
	if e == nil {
		if len(c.m) >= dast.MaxEndpoints || c.bytes+len(k.path) > maxPathBytes {
			h := maphash.String(c.seed, k.client+" "+k.method+" "+k.path)
			if _, seen := c.over[h]; !seen {
				c.dropped++
				if len(c.over) < maxOver {
					c.over[h] = struct{}{}
				}
			}
			return
		}
		c.bytes += len(k.path)
		e = &dast.Endpoint{Client: k.client, Method: k.method, Path: k.path}
		c.m[k] = e
	}
	e.Requests++
	e.Last = status
	e.Normal = e.Normal || isNormal
}

// confirm marks endpoints that answered normally while the actor's session was
// later shown to have held.
func (c *coverage) confirm(ks map[endpointKey]struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range ks {
		if e := c.m[k]; e != nil {
			e.Normal = true
		}
	}
}

func (c *coverage) report() ([]dast.Endpoint, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]dast.Endpoint, 0, len(c.m))
	for _, e := range c.m {
		out = append(out, *e)
	}
	slices.SortFunc(out, func(a, b dast.Endpoint) int {
		return cmp.Or(cmp.Compare(a.Client, b.Client), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method))
	})
	return out, c.dropped
}
