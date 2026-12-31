package dasttest

import "encoding/json"

type m = map[string]any

func op(secured bool, summary string, extra m) m {
	o := m{"summary": summary, "responses": m{"200": m{"description": "OK"}}}
	if !secured {
		o["security"] = []any{}
	}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func param(name, in, typ string, example any) m {
	return m{"name": name, "in": in, "required": true, "schema": m{"type": typ, "example": example}}
}

func body(ref string) m {
	return m{"requestBody": m{"required": true, "content": m{"application/json": m{"schema": m{"$ref": "#/components/schemas/" + ref}}}}}
}

func with(ms ...m) m {
	out := m{}
	for _, x := range ms {
		for k, v := range x {
			out[k] = v
		}
	}
	return out
}

// OpenAPI describes the app, as a developer would: with references, a server
// of its own, and text Warden has to leave out.
func OpenAPI() []byte {
	id := m{"parameters": []any{param("id", "path", "integer", AliceOrder)}}
	q := func(name, typ string, example any) m {
		return m{"parameters": []any{param(name, "query", typ, example)}}
	}
	doc := m{
		"openapi":  "3.0.3",
		"info":     m{"title": "Mug shop", "version": "1.0.0", "description": "See https://docs.shop.invalid/"},
		"servers":  []any{m{"url": "https://shop.invalid/"}},
		"security": []any{m{"session": []any{}}},
		"paths": m{
			"/search":                  m{"get": op(false, "Search", q("q", "string", "mug"))},
			"/items":                   m{"get": op(false, "Show an item", q("id", "string", "1"))},
			"/api/login":               m{"post": op(false, "Sign in", body("Login"))},
			"/api/echo":                m{"get": op(false, "Show the request's headers", nil)},
			"/api/me":                  m{"get": op(true, "Who am I", nil)},
			"/api/orders":              m{"get": op(true, "My orders", nil), "post": op(true, "Order", body("NewOrder"))},
			"/api/orders/{id}":         m{"get": op(true, "An order", id), "delete": op(true, "Cancel an order", id)},
			"/api/orders/{id}/voucher": m{"post": op(true, "Use a voucher", with(id, body("Voucher")))},
			"/api/orders/{id}/pay":     m{"post": op(true, "Pay", id)},
			"/api/orders/{id}/ship":    m{"post": op(true, "Ship", id)},
			"/api/wallet":              m{"get": op(true, "My balance", nil), "put": op(true, "Set my balance", body("Balance"))},
			"/api/wallet/withdraw":     m{"post": op(true, "Withdraw", body("Withdrawal"))},
			"/api/admin/users":         m{"get": op(true, "All users (admins)", nil)},
		},
		"components": m{
			"securitySchemes": m{"session": m{"type": "http", "scheme": "bearer"}},
			"schemas": m{
				"Login": m{"type": "object", "required": []any{"username", "password"}, "properties": m{
					"username": m{"type": "string", "example": "alice"}, "password": m{"type": "string", "format": "password"}, "totp": m{"type": "string"}}},
				"NewOrder": m{"type": "object", "required": []any{"item", "quantity"}, "properties": m{
					"item":     m{"type": "string", "enum": []any{"mug"}},
					"quantity": m{"type": "integer", "minimum": 1, "maximum": 100, "example": 1},
					"discount": m{"type": "number", "minimum": 0, "maximum": 50, "example": 0}}},
				"Voucher":    m{"type": "object", "required": []any{"code"}, "properties": m{"code": m{"type": "string", "example": Voucher}}},
				"Balance":    m{"type": "object", "required": []any{"balance"}, "properties": m{"balance": m{"type": "integer", "minimum": 0, "maximum": 1000, "example": 100}}},
				"Withdrawal": m{"type": "object", "required": []any{"amount"}, "properties": m{"amount": m{"type": "integer", "minimum": 1, "example": 10}}},
			},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		panic(err) // built from literals
	}
	return b
}
