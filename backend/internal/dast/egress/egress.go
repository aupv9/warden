// Package egress is the proxy that every byte of a dynamic scan leaves
// through (cmd/warden-egress). It assumes that the scanner in front of it was
// taken over and that the target behind it is hostile.
//
// A client's request is taken apart, checked and written anew; there is no
// path that forwards bytes. One place dials (upstream.dial), only to the
// origin's port and only an address the policy allows. The proxy signs
// actors in by itself, adds their session to requests and takes it out of
// answers.
//
// The worker drives it over stdin and stdout (dast.Command, dast.Event). The
// traffic ends within a second when it says so, dies, or falls silent.
package egress

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	policyTimeout = 30 * time.Second
	drainTimeout  = 3 * time.Second
	flushTimeout  = 5 * time.Second
)

// Main runs one proxy until its worker is done with it, and returns the
// process's exit code.
func Main(stdin io.Reader, stdout, stderr io.Writer) int { return run(stdin, stdout, stderr, hooks{}) }

// commands reads stdin; the channel closes at its end, or at the first line
// that makes no sense: nobody is steering then.
func commands(stdin io.Reader, done <-chan struct{}) <-chan dast.Command {
	out := make(chan dast.Command)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(stdin)
		sc.Buffer(make([]byte, 0, 64<<10), dast.MaxMessage)
		for sc.Scan() {
			var c dast.Command
			d := json.NewDecoder(bytes.NewReader(sc.Bytes()))
			d.DisallowUnknownFields()
			if d.Decode(&c) != nil {
				return
			}
			select {
			case out <- c:
			case <-done:
				return
			}
		}
	}()
	return out
}

// events writes lines to stdout without ever holding up the proxy: a worker
// that stopped reading must not keep the traffic alive.
type events struct {
	lines chan []byte
	done  chan struct{}
}

func newEvents(stdout io.Writer) *events {
	e := &events{make(chan []byte, 256), make(chan struct{})}
	go func() {
		defer close(e.done)
		for l := range e.lines {
			if _, err := stdout.Write(l); err != nil {
				return
			}
		}
	}()
	return e
}

func (e *events) send(ev dast.Event) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // six bytes for a "<" would burst MaxMessage
	if enc.Encode(ev) != nil {
		return
	}
	select {
	case e.lines <- b.Bytes():
	default:
	}
}

func run(stdin io.Reader, stdout, stderr io.Writer, h hooks) int {
	logger := log.New(stderr, "warden-egress: ", log.LstdFlags|log.LUTC)
	done := make(chan struct{})
	defer close(done)
	cmds := commands(stdin, done)
	out := newEvents(stdout)
	flush := func() {
		close(out.lines)
		select {
		case <-out.done:
		case <-time.After(flushTimeout):
		}
	}

	var policy *dast.EgressPolicy
	select {
	case c, ok := <-cmds:
		if ok && c.Type == dast.CmdPolicy {
			policy = c.Policy
		}
	case <-time.After(policyTimeout):
	}
	err := errors.New("no policy came first")
	var p *proxy
	// Events of the proxy pass through here, so that none follows the report.
	events := make(chan dast.Event, 256)
	if policy != nil {
		p, err = newProxy(policy, logger, func(e dast.Event) {
			select {
			case events <- e:
			default:
			}
		}, h)
	}
	if err != nil {
		logger.Printf("policy refused: %v", err)
		out.send(dast.Event{Type: dast.EventError, Reason: err.Error()})
		flush()
		return 1
	}
	defer p.close()

	deadline := time.NewTimer(time.Until(policy.Deadline))
	defer deadline.Stop()
	ping := time.NewTimer(p.pingTimeout)
	defer ping.Stop()
	go func() {
		defer p.recovered()
		p.run()
	}()
	report := func() {
		// First the report, then the events before it: an actor is only
		// reported as signed in if an event said so.
		r := p.report()
		for more := true; more; {
			select {
			case e := <-events:
				out.send(e)
			default:
				more = false
			}
		}
		if r.Halted != "" {
			out.send(dast.Event{Type: dast.EventHalted, Reason: r.Halted})
		}
		out.send(dast.Event{Type: dast.EventReport, Report: r})
	}
	halted, reported := p.halted, false
	var drained chan struct{} // set by stop
	for {
		select {
		case e := <-events:
			if !reported {
				out.send(e)
			}
		case c, ok := <-cmds:
			switch {
			case ok && c.Type == dast.CmdPing:
				ping.Reset(p.pingTimeout)
			case ok && c.Type == dast.CmdStop && reported:
				flush()
				return 0
			case ok && c.Type == dast.CmdStop && drained == nil:
				drained = make(chan struct{})
				go func() {
					defer close(drained)
					defer p.recovered()
					p.drain(drainTimeout)
				}()
			default:
				// The worker is gone, or not itself. A report would reach nobody.
				p.close()
				logger.Print("stdin closed: stopped")
				return 1
			}
		case <-ping.C:
			p.close()
			logger.Print("no ping: stopped")
			return 1
		case <-deadline.C:
			p.halt(dast.CutTime)
		case <-drained:
			p.close()
			report()
			flush()
			return 0
		case <-halted:
			// It stays, answering clients that it's over, until told to go.
			halted, reported = nil, true
			report()
			if drained != nil {
				flush()
				return 0
			}
		}
	}
}
