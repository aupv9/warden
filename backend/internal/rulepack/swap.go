package rulepack

import (
	"errors"
	"io/fs"
	"os"
)

// swapDirs puts the directory fresh at dst; what was there ends up at fresh,
// for the caller to delete. Where the file system can exchange two names (Linux
// on a local disk) dst always exists. Elsewhere (macOS, NFS) it is missing
// between two renames.
func swapDirs(fresh, dst string) error {
	if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
		return os.Rename(fresh, dst)
	}
	if exchange(fresh, dst) == nil {
		return nil
	}
	old := fresh + ".old"
	if err := os.Rename(dst, old); err != nil {
		return err
	}
	if err := os.Rename(fresh, dst); err != nil {
		return errors.Join(err, os.Rename(old, dst))
	}
	return os.Rename(old, fresh)
}
