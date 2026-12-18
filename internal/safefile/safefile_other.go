// Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build !unix

package safefile

import "os"

// noFollow is nothing here: a path is opened as given.
const noFollow = 0

// openNoFollow opens path. Windows has no owner-only file modes to protect, and
// access follows the ACLs a file inherits, so a path is opened as given.
func openNoFollow(path string, flag int, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag, mode)
}

// checkReplace accepts every existing file: ownership is a matter of ACLs here.
func checkReplace(os.FileInfo) error { return nil }

// checkSpecial accepts every device or pipe, for the same reason.
func checkSpecial(os.FileInfo) error { return nil }

// setMode gives the file mode where the system can. Windows maps it to the
// read-only attribute at most, so a failure is not a reason to stop.
func setMode(f *os.File, mode os.FileMode) error {
	_ = f.Chmod(mode)
	return nil
}

// openRead opens a file to read it.
func openRead(path string) (*os.File, error) { return os.Open(path) }
