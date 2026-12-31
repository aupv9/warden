package dasttest

import (
	"embed"
	"path"
	"strings"
)

//go:embed scenarios/*.yaml
var scenarioFiles embed.FS

// Scenarios are business scenarios for this shop by key, one for each flaw of
// Flaws that only a scenario finds, with its ID as key.
func Scenarios() map[string][]byte {
	out := map[string][]byte{}
	files, err := scenarioFiles.ReadDir("scenarios")
	if err != nil {
		panic(err)
	}
	for _, f := range files {
		b, err := scenarioFiles.ReadFile(path.Join("scenarios", f.Name()))
		if err != nil {
			panic(err)
		}
		out[strings.TrimSuffix(f.Name(), ".yaml")] = b
	}
	return out
}
