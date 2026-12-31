package scenario

import (
	"slices"
	"testing"

	"github.com/aupv9/warden/backend/internal/dast"
)

func TestUnseen(t *testing.T) {
	answered := func(method, path string) dast.Endpoint {
		return dast.Endpoint{Client: "scenario", Method: method, Path: path, Requests: 1, Last: 403}
	}
	for name, c := range map[string]struct {
		path      string
		described []string
		e         dast.Endpoint
		seen      bool
	}{
		"number":            {"/orders/{o}", nil, answered("GET", "/orders/{id}"), true},
		"slug":              {"/orders/{o}", nil, answered("GET", "/orders/order-7"), true},
		"described":         {"/orders/{o}", []string{"/orders/{orderId}"}, answered("GET", "/orders/{orderId}"), true},
		"described literal": {"/orders/{o}", []string{"/orders/{orderId}", "/orders/mine"}, answered("GET", "/orders/mine"), true},
		"part of a segment": {"/files/{f}.json", nil, answered("GET", "/files/a.json"), true},
		"literal id":        {"/orders/1001/{x}", nil, answered("GET", "/orders/{id}/a"), true},
		"root":              {"/", nil, answered("GET", "/"), true},
		"trailing slash":    {"/orders/", nil, answered("GET", "/orders"), true},

		"another literal":     {"/orders/{o}", nil, answered("GET", "/carts/{id}"), false},
		"literal isn't an id": {"/orders/mine", nil, answered("GET", "/orders/{id}"), false},
		"deeper":              {"/orders/{o}", nil, answered("GET", "/orders/{id}/pay"), false},
		"part differs":        {"/files/{f}.json", nil, answered("GET", "/files/a.xml"), false},
		"a pattern isn't one": {"/orders/.*", nil, answered("GET", "/orders/1"), false},
		"method":              {"/orders/{o}", nil, answered("POST", "/orders/{id}"), false},
		"another tool":        {"/orders/{o}", nil, dast.Endpoint{Client: "zap", Method: "GET", Path: "/orders/{id}", Last: 200, Normal: true}, false},
		"no answer":           {"/orders/{o}", nil, dast.Endpoint{Client: "scenario", Method: "GET", Path: "/orders/{id}", Requests: 3}, false},
		"not a path":          {"/orders/{", nil, answered("GET", "/orders/{"), false},
	} {
		r, missing := Unseen([]Request{{Step: "s", Method: "GET", Path: c.path}}, []dast.Endpoint{c.e}, c.described)
		if missing == c.seen || missing && r.Step != "s" {
			t.Errorf("%s: seen %v", name, !missing)
		}
	}
	if _, missing := Unseen(nil, nil, nil); missing {
		t.Error("nothing asked, something missing")
	}
}

func TestParseRequests(t *testing.T) {
	for _, d := range Examples() {
		in, probs := Parse(d.Body)
		if len(probs) > 0 || len(in.Requests) == 0 {
			t.Fatal(d.Key, probs, in.Requests)
		}
		var report []dast.Endpoint
		for _, r := range in.Requests {
			if r.Step == "" || !slices.Contains(in.Paths, r.Path) || !slices.Contains(in.Methods, r.Method) {
				t.Errorf("%s: %+v", d.Key, r)
			}
			x, err := parseText(r.Path)
			if err != nil {
				t.Fatal(err)
			}
			if _, missing := Unseen(in.Requests, report, nil); !missing {
				break // the rest repeat what was seen
			}
			report = append(report, dast.Endpoint{Client: "scenario", Method: r.Method, Path: request{Path: x}.template(nil), Last: 200})
		}
		if r, missing := Unseen(in.Requests, report, nil); missing {
			t.Errorf("%s: %+v unseen", d.Key, r)
		}
	}
}
