//go:build !linux

package rulepack

import "errors"

func exchange(string, string) error { return errors.ErrUnsupported }
