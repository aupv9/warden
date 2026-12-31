package scenario

import (
	"go.yaml.in/yaml/v3"
)

// render writes the canonical form: every field in a fixed order, defaults
// left out. It parses to the same scenario.
func (d *doc) render() ([]byte, error) {
	m := mapNode()
	add(m, "key", strNode(d.Key))
	add(m, "title", strNode(d.Title))
	if d.Description != "" {
		add(m, "description", strNode(d.Description))
	}
	if d.Remediation != "" {
		add(m, "remediation", strNode(d.Remediation))
	}
	add(m, "severity", strNode(string(d.Severity)))
	if len(d.CWE) > 0 {
		add(m, "cwe", strList(d.CWE))
	}
	if len(d.Actors) > 0 {
		add(m, "actors", strList(d.Actors))
	}
	if len(d.Vars) > 0 {
		vs := mapNode()
		for _, v := range d.Vars {
			if v.Generate != "" {
				g := mapNode()
				add(g, "generate", strNode(v.Generate))
				add(vs, v.Name, flow(g))
				continue
			}
			n := value{kind: v.Value.kind, raw: v.Value.s, float: v.Float}.node()
			if v.Value.kind == 's' {
				n = strNode(v.Value.s)
			}
			add(vs, v.Name, n)
		}
		add(m, "variables", vs)
	}
	if d.Rounds > 1 {
		add(m, "rounds", intNode(d.Rounds))
	}
	if len(d.Setup) > 0 {
		add(m, "setup", stepNodes(d.Setup))
	}
	add(m, "steps", stepNodes(d.Steps))
	as := seqNode()
	for _, a := range d.Asserts {
		as.Content = append(as.Content, a.node())
	}
	add(m, "assert", as)
	if len(d.Teardown) > 0 {
		add(m, "teardown", stepNodes(d.Teardown))
	}
	return encodeYAML(m)
}

func strList(ss []string) *yaml.Node {
	n := seqNode()
	for _, s := range ss {
		n.Content = append(n.Content, strNode(s))
	}
	return flow(n)
}

func ints(is []int) *yaml.Node {
	n := seqNode()
	for _, i := range is {
		n.Content = append(n.Content, intNode(i))
	}
	return flow(n)
}

func stepNodes(ss []step) *yaml.Node {
	n := seqNode()
	for _, s := range ss {
		m := mapNode()
		add(m, "id", strNode(s.ID))
		add(m, "as", strNode(s.As))
		add(m, "request", s.Request.node())
		if s.Repeat > 1 {
			add(m, "repeat", intNode(s.Repeat))
		}
		if s.Parallel > 1 {
			add(m, "parallel", intNode(s.Parallel))
		}
		if s.Require != nil {
			r := mapNode()
			if len(s.Require.Status) > 0 {
				add(r, "status", ints(s.Require.Status))
			}
			if len(s.Require.JSON) > 0 {
				cs := seqNode()
				for _, c := range s.Require.JSON {
					cs.Content = append(cs.Content, c.node())
				}
				add(r, "json", cs)
			}
			add(m, "require", r)
		}
		if len(s.Captures) > 0 {
			c := mapNode()
			for _, x := range s.Captures {
				add(c, x.Name, strNode(x.From))
			}
			add(m, "capture", c)
		}
		n.Content = append(n.Content, m)
	}
	return n
}

func paramNodes(ps []param) *yaml.Node {
	n := mapNode()
	for _, p := range ps {
		add(n, p.name, strNode(p.value.source()))
	}
	return n
}

func (r request) node() *yaml.Node {
	m := mapNode()
	add(m, "method", strNode(r.Method))
	add(m, "path", strNode(r.Path.source()))
	if len(r.Query) > 0 {
		add(m, "query", paramNodes(r.Query))
	}
	if len(r.Headers) > 0 {
		add(m, "headers", paramNodes(r.Headers))
	}
	if r.JSON != nil {
		add(m, "json", r.JSON.node())
	}
	if r.Form != nil {
		add(m, "form", paramNodes(r.Form))
	}
	return m
}

func (c check) node() *yaml.Node {
	m := mapNode()
	add(m, "path", strNode(c.Path))
	if c.Op == opExists || c.Op == opAbsent {
		add(m, c.Op, value{kind: 'b', raw: "true"}.node())
	} else {
		add(m, c.Op, c.Want.node())
	}
	return flow(m)
}

func (a assertion) node() *yaml.Node {
	m := mapNode()
	add(m, "id", strNode(a.ID))
	switch {
	case a.Compare != nil:
		c := mapNode()
		add(c, "left", a.Compare.Left.node())
		add(c, a.Compare.Op, a.Compare.Right.node())
		add(m, "compare", flow(c))
		return m
	case a.JSON != nil:
		add(m, "step", strNode(a.Step))
		add(m, "json", a.JSON.node())
	case a.Excludes != "":
		add(m, "step", strNode(a.Step))
		add(m, "body_excludes", strNode("{"+a.Excludes+"}"))
	case a.Count != nil:
		c := mapNode()
		add(c, "status", ints(a.Count.Status))
		add(c, a.Count.Op, intNode(a.Count.N))
		add(m, "step", strNode(a.Step))
		add(m, "count", flow(c))
	default:
		add(m, "step", strNode(a.Step))
		add(m, "status", ints(a.Status))
	}
	return m
}
