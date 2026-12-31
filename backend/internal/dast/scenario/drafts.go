package scenario

import "github.com/aupv9/warden/backend/internal/dast/apispec"

type Draft struct {
	Key, Title string
	Body       []byte // parses without problems
}

type Skipped struct{ Method, Path, Reason string }

// Drafts writes scenarios for a person to complete and review. kind is "bola"
// (what owner can read, other tries to) or "bfla" (operations other must not
// be able to use). operations limits it to those (method, path) pairs when
// not empty.
func Drafts(kind string, api *apispec.API, owner, other string, operations [][2]string) ([]Draft, []Skipped) {
	return nil, nil
}
