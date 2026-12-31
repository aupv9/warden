package egress

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
)

// maxAnswer bounds a response body, as received and decoded: a gzip bomb costs
// no more than a page of this size.
const maxAnswer = 8 << 20

// decode undoes the Content-Encoding, so secrets are found in what a scanner
// reads. ok is false for an encoding the proxy didn't ask for and can't read:
// such a body is withheld.
func decode(body []byte, encodings []string, grow func() bool) (out []byte, cut, ok bool) {
	var steps []string
	for _, e := range encodings {
		for _, t := range strings.Split(e, ",") {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" && t != "identity" {
				steps = append(steps, t)
			}
		}
	}
	if len(steps) > 2 {
		return nil, false, false
	}
	for i := len(steps) - 1; i >= 0 && len(body) > 0; i-- {
		var r io.Reader
		var err error
		switch steps[i] {
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(body))
		case "deflate": // zlib by the standard, raw deflate from some servers
			if r, err = zlib.NewReader(bytes.NewReader(body)); err != nil {
				r, err = flate.NewReader(bufio.NewReader(bytes.NewReader(body))), nil
			}
		default:
			return nil, false, false
		}
		if err != nil { // mislabelled: a scanner's client fails on it as well
			return nil, false, false
		}
		var more bool
		body, more, err = readCapped(r, maxAnswer, grow)
		cut = cut || more || err != nil
	}
	return body, cut, true
}
