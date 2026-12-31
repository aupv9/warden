package scenario

import (
	"embed"
	"path"
)

//go:embed examples/*.yaml
var exampleFiles embed.FS

// Examples are complete scenarios to start from, one for each kind of rule:
// access to another's object, access by role, values out of range, a skipped
// step, reuse and a race. They are written for an imaginary shop.
func Examples() []Draft {
	files, err := exampleFiles.ReadDir("examples")
	if err != nil {
		panic("scenario: embedded examples: " + err.Error())
	}
	var out []Draft
	for _, f := range files {
		b, err := exampleFiles.ReadFile(path.Join("examples", f.Name()))
		if err != nil {
			panic("scenario: embedded examples: " + err.Error())
		}
		in, probs := Parse(b)
		if len(probs) > 0 {
			panic("scenario: example " + f.Name() + ": " + probs[0].Message)
		}
		out = append(out, Draft{Key: in.Key, Title: in.Title, Body: b})
	}
	return out
}
