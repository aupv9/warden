// Package session is the worker's end of the egress proxy's protocol
// (dast.Command, dast.Event).
package session

import (
	"context"
	"errors"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// Session drives one proxy and pings it until Stop.
type Session struct{}

// Start sends the policy and waits until the proxy is ready and every actor
// has signed in or failed to. On error the proxy is closed; an error the
// target or its credentials caused is an *Error.
func Start(ctx context.Context, proc sandbox.EgressProc, policy dast.EgressPolicy) (*Session, error) {
	return nil, errors.New("session: not implemented")
}

// Error carries a dast.Err* code.
type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

func (s *Session) CA() []byte { return nil }

// Auth is the actors' state so far.
func (s *Session) Auth() map[string]dast.AuthState { return nil }

// Halted is closed once the proxy stopped forwarding by itself or was lost;
// Reason then says why (a dast.Cut* or Err* code).
func (s *Session) Halted() <-chan struct{} { return nil }

func (s *Session) Reason() string { return "" }

// Stop ends the traffic, collects the report and closes the proxy. The report
// of a lost proxy has Halted set to dast.ErrEgress.
func (s *Session) Stop(ctx context.Context) dast.EgressReport { return dast.EgressReport{} }

// Kill closes the proxy at once, without a report: the kill switch.
func (s *Session) Kill() {}
