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
	names   int // bytes of Params in the report
	seed    maphash.Seed
	over    map[uint64]struct{} // endpoints dropped, as hashes
	dropped int64
	// lost are endpoints for which a request was refused that the scanner
	// thinks it sent. If it was the attack that once found a problem, the
	// harmless requests that did arrive prove nothing: about these parameters,
	// or about any if there are no names.
	lost      map[endpointKey][]string
	lostBytes int
	lostAll   bool // too many to tell apart
}

type endpointKey struct{ client, method, path string }

const (
	// maxPathBytes keeps the report well inside dast.MaxMessage.
	maxPathBytes = 8 << 20
	maxOver      = 200_000
	// maxNameBytes bounds all Params: JSON escapes may double them, so with the
	// paths the report has at most 24 of MaxMessage's 32 MiB of text.
	maxNameBytes = 4 << 20
)

func newCoverage() *coverage {
	return &coverage{m: map[endpointKey]*dast.Endpoint{}, seed: maphash.MakeSeed(), over: map[uint64]struct{}{}, lost: map[endpointKey][]string{}}
}

func normal(status int) bool {
	return status > 0 && status < 500 && !slices.Contains([]int{401, 403, 404, 405, 429}, status)
}

// add records an answer. names are the request's parameters, which count only
// when the answer was normal.
func (c *coverage) add(k endpointKey, status int, isNormal bool, names []string) {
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
		e = &dast.Endpoint{Client: k.client, Method: k.method, Path: k.path, Params: []string{}}
		c.m[k] = e
	}
	e.Requests++
	e.Last = status
	if isNormal {
		c.works(e, names)
	}
}

// loss is what a refused request may have been testing.
type loss struct {
	all   bool
	names []string
}

// lose makes the report say nothing about the parameters of k that l names.
func (c *coverage) lose(k endpointKey, l loss) {
	c.mu.Lock()
	defer c.mu.Unlock()
	had, have := c.lost[k]
	if c.lostAll || !l.all && len(l.names) == 0 || have && had == nil {
		return
	}
	if !have {
		c.lostBytes += len(k.method) + len(k.path)
	}
	if !l.all {
		for _, n := range l.names {
			if !slices.Contains(had, n) {
				had = append(had, n)
				c.lostBytes += len(n)
			}
		}
	}
	if l.all || len(had) > dast.MaxParams {
		had = nil
	}
	if len(c.lost) >= dast.MaxEndpoints || c.lostBytes > maxPathBytes {
		c.lost, c.lostAll = nil, true
		return
	}
	c.lost[k] = had
}

// works needs c.mu.
func (c *coverage) works(e *dast.Endpoint, names []string) {
	e.Normal = true
	for _, n := range names {
		size := len(n) + 3 // quotes and comma
		if len(e.Params) < dast.MaxParams && c.names+size <= maxNameBytes && !slices.Contains(e.Params, n) {
			e.Params = append(e.Params, n)
			c.names += size
		}
	}
}

// pending are endpoints that answered normally and wait for proof that the
// session held, with the names of their parameters.
type pending struct {
	m     map[endpointKey][]string
	bytes int
}

func newPending() *pending { return &pending{m: map[endpointKey][]string{}} }

func (p *pending) add(k endpointKey, names []string) {
	had := p.m[k]
	for _, n := range names {
		if len(had) < dast.MaxParams && p.bytes+len(n) <= maxNameBytes && !slices.Contains(had, n) {
			had = append(had, n)
			p.bytes += len(n)
		}
	}
	p.m[k] = had
}

// confirm marks endpoints that answered normally while the actor's session was
// later shown to have held.
func (c *coverage) confirm(p *pending) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, names := range p.m {
		if e := c.m[k]; e != nil {
			c.works(e, names)
		}
	}
}

func (c *coverage) report() ([]dast.Endpoint, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]dast.Endpoint, 0, len(c.m))
	for k, e := range c.m {
		o := *e
		o.Params = slices.Sorted(slices.Values(e.Params))
		lost, some := c.lost[k]
		if some && lost == nil || c.lostAll || o.Params == nil {
			o.Params = []string{}
		}
		o.Params = slices.DeleteFunc(o.Params, func(n string) bool { return slices.Contains(lost, n) })
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b dast.Endpoint) int {
		return cmp.Or(cmp.Compare(a.Client, b.Client), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method))
	})
	return out, c.dropped
}
