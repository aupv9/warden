package servicetest

import (
	"context"
	"slices"

	"github.com/aupv9/warden/backend/internal/domain/compliance"
	"github.com/aupv9/warden/backend/internal/service"
)

func matchCompliance(q service.IssueQuery, i IssueRow) bool {
	if len(q.Confidences) > 0 && (i.Confidence == nil || !slices.Contains(q.Confidences, *i.Confidence)) {
		return false
	}
	return q.OWASP == "" || slices.Contains(compliance.OWASP(i.Tool, i.RuleID, i.CWE), q.OWASP)
}

// CWECounts gives one entry per issue; the store groups them.
func (f *Fake) CWECounts(_ context.Context, q service.IssueQuery) ([]service.CWECount, error) {
	if err := f.fail("CWECounts"); err != nil {
		return nil, err
	}
	var out []service.CWECount
	for id, i := range f.st.Issues {
		if f.match(q, id, i) {
			out = append(out, service.CWECount{CWEs: compliance.EffectiveCWEs(i.Tool, i.RuleID, i.CWE), Severity: i.Severity, N: 1})
		}
	}
	return out, nil
}
