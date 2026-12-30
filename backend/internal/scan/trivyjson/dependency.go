package trivyjson

import (
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// Values of sarif.Finding.Dependency.
const (
	Direct   = "direct"
	Indirect = "indirect"
)

// maxEdges bounds the DependsOn entries of a whole report. A real lockfile has
// a few per package; past this the chains are left out and only
// direct/indirect, which Trivy states per package, is kept.
const maxEdges = 2_000_000

// listsDependencies are the lockfile types (Trivy's names) that say what each
// package depends on, peer dependencies included (yarn.lock leaves those out).
// go.mod, pom.xml, Pipfile.lock, requirements.txt and gradle.lockfile don't.
var listsDependencies = []string{"npm", "pnpm", "poetry", "uv", "composer", "bundler", "cargo", "nuget"}

// graph is one target's packages (a lockfile's) and what they depend on, as
// Trivy reports them. The report is hostile: ids may repeat, be missing or
// form cycles, and edges may point nowhere.
type graph struct {
	chains bool // whether edges are kept
	// nodes: one per name and version, though Trivy may list the same one more
	// than once (pnpm: per set of peers); direct wins, dependencies add up.
	nodes   []node
	byID    map[string]int32
	byName  map[nameVersion]int32
	settled bool
}

type nameVersion struct{ name, version string }

type node struct {
	nameVersion
	relationship string // Direct, Indirect or "" (unknown)
	deps         [][]string
	depth        int32 // packages in the shortest chain up to this one; 0: none found
	parent       int32 // the previous package of that chain
}

func newGraph(chains bool) *graph {
	return &graph{chains: chains, byID: map[string]int32{}, byName: map[nameVersion]int32{}}
}

// add records one package. Trivy's root and workspace packages are the
// project itself: a chain never starts at them. (They aren't used to tell
// direct from indirect either: a go.mod's root "depends on" every module it
// lists, the indirect ones too.)
func (g *graph) add(id, name, version, relationship string, deps []string) {
	switch relationship {
	case Direct, Indirect:
	case "root", "workspace":
		return
	default:
		relationship = ""
	}
	nv := nameVersion{name, version}
	i, ok := g.byName[nv]
	if !ok {
		i = int32(len(g.nodes))
		g.nodes = append(g.nodes, node{nameVersion: nv, relationship: relationship})
		g.byName[nv] = i
	}
	n := &g.nodes[i]
	if relationship == Direct || n.relationship == "" {
		n.relationship = relationship
	}
	if g.chains && len(deps) > 0 {
		n.deps = append(n.deps, deps)
	}
	if _, ok := g.byID[id]; !ok && id != "" {
		g.byID[id] = i
	}
}

// settle finds every package's shortest chain with one breadth-first search
// from all direct dependencies at once: each package is entered once and each
// edge is read once, whatever the graph looks like.
func (g *graph) settle() {
	if g.settled {
		return
	}
	g.settled = true
	var queue []int32
	for i := range g.nodes {
		if g.nodes[i].relationship == Direct {
			g.nodes[i].depth = 1
			queue = append(queue, int32(i))
		}
	}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		for _, deps := range g.nodes[i].deps {
			for _, id := range deps {
				if j, ok := g.byID[id]; ok && g.nodes[j].depth == 0 {
					g.nodes[j].depth, g.nodes[j].parent = g.nodes[i].depth+1, i
					queue = append(queue, j)
				}
			}
		}
	}
}

// needed returns the packages that another package depends on.
func (g *graph) needed() map[nameVersion]bool {
	out := map[nameVersion]bool{}
	for i := range g.nodes {
		for _, deps := range g.nodes[i].deps {
			for _, id := range deps {
				if j, ok := g.byID[id]; ok && int(j) != i {
					out[g.nodes[j].nameVersion] = true
				}
			}
		}
	}
	return out
}

// find returns how the project depends on a package and the shortest chain
// that brings it in, "name@version" from a direct dependency to the package
// itself. The chain is nil when Trivy doesn't give one, and when it is longer
// than sarif.MaxDependencyPath: a cut chain would name the wrong parent.
func (g *graph) find(name, version string) (dependency string, path []string) {
	i, ok := g.byName[nameVersion{name, version}]
	if !ok {
		return "", nil
	}
	g.settle()
	n := &g.nodes[i]
	if n.depth == 0 || n.depth > sarif.MaxDependencyPath {
		return n.relationship, nil
	}
	path = make([]string, n.depth)
	for at := len(path) - 1; at >= 0; at-- {
		path[at] = g.nodes[i].name + "@" + g.nodes[i].version
		i = g.nodes[i].parent
	}
	return n.relationship, path
}

// Annotate sets Dependency and DependencyPath on Trivy's vulnerability
// findings (parsed from the SARIF converted from this report) by file path,
// package and version. Packages need their FilePath set. A finding whose
// package isn't found, or whose lockfile format doesn't say (requirements.txt,
// Pipfile.lock, gradle.lockfile, the packages in an image), is left as it is.
func (r *Report) Annotate(findings []sarif.Finding) {
	targets := map[string][]*graph{} // by file path; two targets may share one
	seen := map[string]bool{}
	for _, p := range r.Packages {
		if g := r.graphs[p.Target]; g != nil && !seen[p.Target] {
			seen[p.Target] = true
			targets[p.FilePath] = append(targets[p.FilePath], g)
		}
	}
	for i := range findings {
		f := &findings[i]
		if f.Tool != "trivy" || f.PackageName == "" {
			continue
		}
		for _, g := range targets[f.FilePath] {
			dep, path := g.find(clean(f.PackageName, MaxPkgName), clean(f.PackageVersion, MaxPkgVersion))
			if dep != "" {
				f.Dependency, f.DependencyPath = dep, path
				break
			}
		}
	}
}
