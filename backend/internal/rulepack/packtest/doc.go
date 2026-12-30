// Package packtest checks Warden's own Opengrep rules (rules/pack/wdn): the
// rules' metadata on every "go test", and their findings on the fixtures in
// rules/pack/tests with the pinned Opengrep under "make test-rules".
//
// A fixture is a source file with ".txt" appended, so that scanning this
// repository doesn't report the vulnerable code in it. A comment line names what
// the next line must do:
//
//	// ruleid: sql-injection       the rule reports it
//	// ok: sql-injection           the rule doesn't
//	// todoruleid: sql-injection   known miss (not checked, only documented)
//
// Any other finding fails the test, whichever rule made it.
package packtest
