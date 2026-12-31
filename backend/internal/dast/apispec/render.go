package apispec

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
)

type object = map[string]any

// OpenAPI renders an OpenAPI 3.0 document whose only server is origin. It is
// built from the struct alone: nothing in it is copied from what was uploaded.
func (a *API) OpenAPI(origin string) ([]byte, error) {
	if a == nil {
		return nil, errors.New("apispec: no API")
	}
	o, err := dast.ParseBaseURL(origin)
	if err != nil {
		return nil, errors.New("apispec: origin " + err.Error())
	}
	paths := map[string]object{}
	anySecured := false
	for _, op := range a.Operations {
		item := paths[op.Path]
		if item == nil {
			item = object{}
			paths[op.Path] = item
		}
		out := object{"responses": object{"default": object{"description": "any"}}}
		if len(op.Params) > 0 {
			params := []object{}
			for _, p := range op.Params {
				params = append(params, object{"name": p.Name, "in": p.In, "required": p.Required, "schema": p.Schema.render()})
			}
			out["parameters"] = params
		}
		if op.Body != nil {
			out["requestBody"] = object{"required": true, "content": object{op.BodyType: object{"schema": op.Body.render()}}}
		}
		if op.Secured {
			anySecured = true
			out["security"] = []object{{"actor": []string{}}}
		}
		item[strings.ToLower(op.Method)] = out
	}
	doc := object{
		"openapi": "3.0.3",
		"info":    object{"title": a.Title, "version": "1"},
		"servers": []object{{"url": o.String()}},
		"paths":   paths,
	}
	if anySecured {
		// Only says that an operation wants a credential; the proxy adds it.
		doc["components"] = object{"securitySchemes": object{"actor": object{"type": "http", "scheme": "bearer"}}}
	}
	return marshal(doc)
}

func (s *Schema) render() object {
	if s == nil {
		return object{"type": "string"}
	}
	out := object{"type": s.Type}
	if s.Format != "" {
		out["format"] = s.Format
	}
	if len(s.Enum) > 0 {
		out["enum"] = s.Enum
	}
	if s.Example != nil {
		out["example"] = s.Example
	}
	if len(s.Required) > 0 {
		out["required"] = s.Required
	}
	if len(s.Properties) > 0 {
		ps := object{}
		for k, p := range s.Properties {
			ps[k] = p.render()
		}
		out["properties"] = ps
	}
	if s.Items != nil {
		out["items"] = s.Items.render()
	}
	if s.Minimum != nil {
		out["minimum"] = *s.Minimum
	}
	if s.Maximum != nil {
		out["maximum"] = *s.Maximum
	}
	if s.MaxLength != nil {
		out["maxLength"] = *s.MaxLength
	}
	return out
}

// marshal is deterministic: maps are written in key order.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// longestOrigin is as long as any target's.
var longestOrigin = "https://" + strings.TrimSuffix(strings.Repeat(strings.Repeat("a", 61)+".", 4), ".") + ":65535"

// fits: the stored and the rendered form both stay under limit. The database
// measures jsonb as text, which has a space after every ":" and ",".
func fits(a *API, limit int) bool {
	stored, err := marshal(a)
	if err != nil || len(stored)+bytes.Count(stored, []byte(":"))+bytes.Count(stored, []byte(",")) > limit {
		return false
	}
	doc, err := a.OpenAPI(longestOrigin)
	return err == nil && len(doc) <= limit
}
