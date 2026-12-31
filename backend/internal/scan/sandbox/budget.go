package sandbox

import (
	"context"
	"slices"
	"strconv"
	"time"
)

// minBudget is planned with even when less is left.
const minBudget = time.Minute

func seconds(d time.Duration) string { return strconv.Itoa(int(d / time.Second)) }

// ForDeadline returns spec planning with the time ctx leaves, for a tool that
// can give up part of its work (BudgetArg): scan.timeout may end the scan before
// the tool's own limit, and would take the results it already has with it. Every
// sandbox backend calls it before it starts the tool.
func (s ToolSpec) ForDeadline(ctx context.Context) ToolSpec {
	end, ok := ctx.Deadline()
	if !ok || s.BudgetArg <= 0 || s.BudgetArg >= len(s.Command) {
		return s
	}
	n, err := strconv.Atoi(s.Command[s.BudgetArg])
	if err != nil {
		return s
	}
	budget := time.Duration(n) * time.Second
	left := time.Until(end) - (s.Timeout - budget)
	if left < budget {
		s.Command = slices.Clone(s.Command)
		s.Command[s.BudgetArg] = seconds(max(left, minBudget))
	}
	return s
}
