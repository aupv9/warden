package zap

import (
	"errors"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// Tool implements engine.Tool.
type Tool struct{}

var _ engine.Tool = Tool{}

var errStub = errors.New("zap: not implemented")

func (Tool) Name() string { return dast.ToolZAP }

func (Tool) Files(engine.Input) (map[string][]byte, error) { return nil, errStub }

func (Tool) Spec(engine.Input) sandbox.ToolSpec {
	return sandbox.ToolSpec{Name: dast.ToolZAP, Network: true}
}

func (Tool) Parse(string, engine.Input) (engine.Output, error) { return engine.Output{}, errStub }
