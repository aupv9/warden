package rulepack

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// doubtedRules are upstream rules that were mostly wrong on real projects,
// whatever confidence they state themselves: they ship with LOW confidence,
// so their findings stay below High and don't fail the default gate. The
// value is the evidence. They still run: a doubted rule is shown, not hidden.
// One list per group of languages (precision_*.go). A rule of Warden's own
// states its confidence in its own file.
var doubtedRules = func() map[string]string {
	all := map[string]string{}
	for _, m := range []map[string]string{doubtedBackend, doubtedWeb} {
		maps.Copy(all, m)
	}
	return all
}()

// doubt lowers the rule's confidence to LOW, in its text and its metadata.
func (r *rule) doubt() error {
	if r.confidence() == "low" {
		return nil
	}
	for i := 0; i+1 < len(r.node.Content); i += 2 {
		if r.node.Content[i].Value != "metadata" || r.node.Content[i+1].Kind != yaml.MappingNode {
			continue
		}
		meta := r.node.Content[i+1].Content
		for j := 0; j+1 < len(meta); j += 2 {
			v := meta[j+1]
			l, c := v.Line-r.firstLine, v.Column-1
			if meta[j].Value != "confidence" || v.Kind != yaml.ScalarNode {
				continue
			}
			if v.Style != 0 || l < 0 || l >= len(r.lines) || c < 0 || c > len(r.lines[l]) || !strings.HasPrefix(r.lines[l][c:], v.Value) {
				return errors.New("can't find the confidence in the rule's text")
			}
			r.lines = slices.Clone(r.lines)
			r.lines[l] = r.lines[l][:c] + "LOW" + r.lines[l][c+len(v.Value):]
			v.Value = "LOW"
			r.meta["confidence"] = []string{"LOW"}
			return nil
		}
	}
	return errors.New("states no confidence to lower")
}
