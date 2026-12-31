package main

import (
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// checkFlowReport makes sure that Joern's SARIF holds nothing of the scanned
// code: nothing redacts it, so a secret on a flagged line would be in it as it
// is. Every string of the results, and of what the report says about its run,
// must be a text of the rules (which are in the image) or a path of the upload,
// and there is no snippet at all, not even an empty one.
func checkFlowReport(path, src string) error {
	doc, err := sarif.Load(path)
	if err != nil {
		return err
	}
	runs, _ := doc["runs"].([]any)
	for _, v := range runs {
		run, _ := v.(map[string]any)
		known := map[string]bool{"error": true, "warning": true, "note": true, "none": true}
		walk(run["tool"], func(_, s string) { known[s] = true })
		for _, part := range []string{"results", "properties"} {
			var bad error
			walk(run[part], func(key, s string) {
				if key == "snippet" {
					bad = fmt.Errorf("joern: %s holds a snippet", part)
				}
				if s == "" || known[s] || part == "properties" && key == "name" && slices.Contains(sarif.FlowLanguages(), s) {
					return
				}
				if st, err := fs.Stat(os.DirFS(src), s); err == nil && st.Mode().IsRegular() {
					return
				}
				// Not the text itself: it may be the secret.
				bad = fmt.Errorf("joern: %s holds text (%d bytes, under %q) that is neither its rules' nor a file's name", part, len(s), key)
			})
			if bad != nil {
				return bad
			}
		}
	}
	return nil
}

// walk calls f for every string of v with the key it is under, and for every
// key with "".
func walk(v any, f func(key, s string)) {
	var at func(key string, v any)
	at = func(key string, v any) {
		switch t := v.(type) {
		case string:
			f(key, t)
		case []any:
			for _, e := range t {
				at(key, e)
			}
		case map[string]any:
			for k, e := range t {
				f(k, "")
				at(k, e)
			}
		}
	}
	at("", v)
}
