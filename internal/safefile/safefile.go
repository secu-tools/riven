// Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package safefile reads and writes the files riven keeps: pieces, key files,
// the input of a split and the data a combine recovers.
//
// The place these files go is often a folder other users can write to as well:
// a shared drive, a synced folder, /tmp. Whoever else can write there can leave
// something at the name riven is about to use before it gets there. So an
// existing name is only written through when that cannot hand the data to
// someone else or damage a file elsewhere:
//
//   - a symbolic link is followed only when it belongs to the user running
//     riven or to the system, so a link another user planted cannot point the
//     write at one of the user's own files and replace it;
//   - an existing regular file is replaced only when it belongs to the user and
//     has no other name, so a file another user made, and can still read, never
//     receives the data, and a hard link cannot carry the write to another file;
//   - a link is followed one step at a time, and each step is held to the same
//     rule, so a link of the user's cannot lead on to one another user planted;
//     a link with other names (hard links) is not followed, since anyone could
//     have given a link of root's a name in their own folder;
//   - a pipe, socket or device is written to only when it belongs to the user
//     or to the system, so a pipe another user made cannot carry the data to
//     whoever reads it;
//   - an existing file is given its mode before anything is written to it, and
//     one that cannot be is not written at all.
//
// A file is read by what was opened rather than by its name, so it cannot be
// swapped between a check and the read for a pipe or an endless device.
//
// Devices such as /dev/null and /dev/tty are written as before. Windows governs access by
// inherited ACLs rather than owners and modes, so there only the replacing and
// the reading are done this way.
package safefile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// ErrNotYours is an existing file at the path that another user owns.
var ErrNotYours = errors.New("a file another user owns is already there, and that user could read what " +
	"is written to it; remove it or write somewhere else")

// ErrLinked is an existing file at the path that has other names too.
var ErrLinked = errors.New("the file there has other names (hard links), so writing to it would " +
	"change those files too; remove it or write somewhere else")

// ErrForeignLink is a symbolic link at the path that another user owns.
var ErrForeignLink = errors.New("a symbolic link another user owns is there, so that user chose " +
	"where the data would go; remove it or write somewhere else")

// Write stores data at path with owner-only permissions. It is how every file
// that must stay private is written: pieces, private keys and recovered data.
func Write(path string, data []byte) error { return WriteMode(path, data, 0o600) }

// WriteMode is Write giving the file mode rather than owner-only permissions,
// for a file meant to be shared such as a public key. A new file takes mode
// less the umask, as any new file does; an existing one is given mode exactly.
func WriteMode(path string, data []byte, mode os.FileMode) error {
	return write(path, data, mode, nil)
}

// WriteChecked is Write asking check about the file once it is open and before
// anything is written. A refusal from check is returned and nothing is written.
// It is for a check only the opened file can answer, such as whether it is a
// terminal: a name like /dev/tty or /dev/stdout says nothing until it is opened.
func WriteChecked(path string, data []byte, check func(*os.File) error) error {
	return write(path, data, 0o600, check)
}

func write(path string, data []byte, mode os.FileMode, check func(*os.File) error) error {
	f, err := openForWrite(path, mode)
	if err != nil {
		return fmt.Errorf("writing %q: %w", path, err)
	}
	if check != nil {
		if err := check(f); err != nil {
			_ = f.Close()
			return err
		}
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("writing %q: %w", path, err)
	}
	return nil
}

// openForWrite opens path for writing, creating it with mode.
//
// A name nothing holds is created exclusively, so the new file is known to be
// the user's, empty and of one name, and needs no further checks. Anything at
// the name already is checked before it is emptied, so a refused file keeps
// what it held.
func openForWrite(path string, mode os.FileMode) (*os.File, error) {
	const flag = os.O_WRONLY | os.O_CREATE
	f, err := os.OpenFile(path, flag|os.O_EXCL|noFollow, mode)
	if !errors.Is(err, fs.ErrExist) {
		return f, err
	}
	if f, err = openNoFollow(path, flag, mode); err != nil {
		return nil, err
	}
	// What was opened is what is checked: the name may have changed since any
	// look at it, so this is the check that counts.
	st, err := f.Stat()
	switch {
	case err != nil:
	case st.Mode().IsRegular():
		err = checkReplace(st)
		if err == nil {
			err = setMode(f, mode)
		}
		if err == nil {
			err = f.Truncate(0)
		}
	default:
		err = checkSpecial(st)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// ReadLimited reads a file of any kind whole, refusing one that holds more than
// limit bytes. It is for a small file the user names, such as a key file, which
// may well be a pipe: --identity <(pass show riven.key) keeps a key off the disk.
// The read stops one byte past limit, so even an endless device costs no more.
func ReadLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		clear(buf)
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	if int64(len(buf)) > limit {
		clear(buf)
		return nil, fmt.Errorf("%q: more than %d bytes, which is more than it can be", path, limit)
	}
	return buf, nil
}

// ReadRegular reads a regular file whole, refusing anything else, and anything
// larger than limit bytes when limit is positive.
//
// What is checked is the file opened, not the name: looking the name up twice,
// once to check it and once to read it, would let a file be swapped between the
// two for a link to an endless device such as /dev/zero, read until memory runs
// out, or for a pipe that is never written. The read takes the size the open
// file had, and no more.
func ReadRegular(path string, limit int64) ([]byte, error) {
	f, err := openRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%q: not a regular file", path)
	}
	if limit > 0 && st.Size() > limit {
		return nil, fmt.Errorf("%q: %d bytes is more than it can be (limit %d)", path, st.Size(), limit)
	}
	buf := make([]byte, st.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	return buf, nil
}
