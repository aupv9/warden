// Package apispec reads the API description of a target, OpenAPI or GraphQL,
// and renders a safe subset again. Scanners only get what was rendered: they
// never fetch a description, follow a reference or see a server URL from it.
package apispec

import (
	"bytes"
	"unicode/utf8"
)

// MaxBody bounds a description as submitted, MaxStored as rendered.
const (
	MaxBody   = 900 << 10
	MaxStored = 4 << 20
)

type Problem struct {
	Line, Column int // 1-based, 0 when unknown
	Message      string
}

type API struct {
	Format     string      `json:"format"` // openapi or graphql
	Title      string      `json:"title"`
	Operations []Operation `json:"operations"`
	// SDL is the rendered GraphQL schema, and GraphQLPath its endpoint.
	SDL         string `json:"sdl,omitempty"`
	GraphQLPath string `json:"graphql_path,omitempty"`
}

type Operation struct {
	Method string  `json:"method"`
	Path   string  `json:"path"` // template, base path included: /v1/users/{id}
	Params []Param `json:"params"`
	// Body is a JSON schema subset, nil without a JSON or form body.
	Body     *Schema `json:"body"`
	BodyType string  `json:"body_type,omitempty"` // application/json or application/x-www-form-urlencoded
	Secured  bool    `json:"secured"`
}

type Param struct {
	Name     string  `json:"name"`
	In       string  `json:"in"` // path, query or header
	Required bool    `json:"required"`
	Schema   *Schema `json:"schema"`
}

type Schema struct {
	Type       string             `json:"type"`
	Format     string             `json:"format,omitempty"`
	Enum       []any              `json:"enum,omitempty"`
	Example    any                `json:"example,omitempty"`
	Required   []string           `json:"required,omitempty"`
	Properties map[string]*Schema `json:"properties,omitempty"`
	Items      *Schema            `json:"items,omitempty"`
	Minimum    *float64           `json:"minimum,omitempty"`
	Maximum    *float64           `json:"maximum,omitempty"`
	MaxLength  *int               `json:"max_length,omitempty"`
}

// Parse reads a description; problems is empty exactly when it is valid. The
// result is what is stored (as its JSON, dast_target_version.api_spec).
func Parse(body []byte) (*API, []Problem) {
	return parse(body, MaxBody)
}

func parse(body []byte, limit int) (*API, []Problem) {
	p := &problems{}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	switch {
	case len(body) > limit:
		p.add(0, 0, "the description is larger than %d KiB", limit>>10)
		return nil, p.list
	case !utf8.Valid(body):
		p.add(0, 0, "the description is not valid UTF-8")
		return nil, p.list
	case len(bytes.TrimSpace(body)) == 0:
		p.add(0, 0, "the description is empty")
		return nil, p.list
	}
	var api *API
	if isSDL(body) {
		api = parseGraphQL(p, body)
	} else {
		api = parseOpenAPI(p, body, MaxStored)
	}
	if len(p.list) > 0 {
		return nil, p.list
	}
	return api, nil
}

// Templates are the operations' paths, for dast.Template.
func (a *API) Templates() []string {
	if a == nil {
		return nil
	}
	var out []string
	for _, o := range a.Operations {
		out = append(out, o.Path)
	}
	return out
}
