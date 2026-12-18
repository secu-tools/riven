// Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build unix

package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// noFollow keeps an open from following a link at the last element of a path.
const noFollow = syscall.O_NOFOLLOW

// maxLinks is how many links a path may pass through, as the system allows.
const maxLinks = 40

// euid is the user files must belong to. It is a variable so the tests can act
// as another user, which they could not otherwise do without root.
var euid = os.Geteuid

// openNoFollow opens path, following a symbolic link only when it belongs to the
// user or to root and has no other name: /dev/stdout is such a link, and so is
// one the user made. A link is followed one step at a time, and each step must
// pass, so a trusted link cannot lead on to one another user planted. A link
// that fails is refused before anything is created where it points.
//
// A pipe, socket or device another user owns is refused before it is opened,
// as opening a pipe to write waits for someone to read it.
func openNoFollow(path string, flag int, mode os.FileMode) (*os.File, error) {
	for links := 0; ; {
		st, err := os.Lstat(path)
		switch {
		case err != nil:
			// Nothing is there, or nothing that can be looked at: the open
			// below creates the file or says why it cannot.
		case st.Mode()&os.ModeSymlink != 0:
			if links++; links > maxLinks {
				return nil, fmt.Errorf("more than %d symbolic links: %w", maxLinks, syscall.ELOOP)
			}
			next, err := followLink(path, st)
			if err != nil {
				return nil, err
			}
			if next == "" {
				// A link to a pipe or socket that has no name, such as
				// /proc/self/fd/1 for a pipe on Linux: only the system can
				// follow it, and the opened file is checked as any other.
				return os.OpenFile(path, flag, mode)
			}
			path = next
			continue
		case !st.Mode().IsRegular():
			if err := checkSpecial(st); err != nil {
				return nil, err
			}
		}
		f, err := os.OpenFile(path, flag|noFollow, mode)
		if err != nil {
			// A link put there since the look above fails the open (ELOOP,
			// or EMLINK on FreeBSD); look again, and judge the link.
			if st, lerr := os.Lstat(path); lerr == nil && st.Mode()&os.ModeSymlink != 0 && links < maxLinks {
				continue
			}
			return nil, err
		}
		return f, nil
	}
}

// followLink returns where the link at path leads, refusing one the user may not
// trust. It returns "" for a link only the system can follow.
func followLink(path string, st os.FileInfo) (string, error) {
	sys, ok := statOf(st)
	if !ok || (int(sys.Uid) != euid() && sys.Uid != 0) {
		return "", ErrForeignLink
	}
	if uint64(sys.Nlink) > 1 {
		return "", ErrLinked
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", err
	}
	// The link read must be the link judged, not one swapped in between.
	if again, err := os.Lstat(path); err != nil || !os.SameFile(st, again) {
		return "", errors.New("the link there changed while it was being read; try again")
	}
	if kernelObject(target) {
		return "", nil
	}
	if filepath.IsAbs(target) {
		return target, nil
	}
	// Not cleaned: ".." after a linked folder means its parent on the disk, as
	// the system reads it, not the folder before it in the name.
	return filepath.Dir(path) + string(filepath.Separator) + target, nil
}

// kernelObject reports whether a link's target names something the system keeps
// without a path, as Linux shows an open pipe as pipe:[1234] or a file removed
// since it was opened with " (deleted)" after its old name.
func kernelObject(target string) bool {
	if strings.HasSuffix(target, " (deleted)") {
		return true
	}
	return !strings.Contains(target, "/") &&
		(strings.HasPrefix(target, "anon_inode:") || strings.Contains(target, ":[") && strings.HasSuffix(target, "]"))
}

// checkReplace refuses an existing regular file the user does not own, or
// one with more than one name.
func checkReplace(st os.FileInfo) error {
	sys, ok := statOf(st)
	if !ok {
		return nil
	}
	if int(sys.Uid) != euid() {
		return ErrNotYours
	}
	if uint64(sys.Nlink) > 1 {
		return ErrLinked
	}
	return nil
}

// checkSpecial refuses a pipe, socket or device that belongs to neither the user
// nor root. Only root can make a device, so in practice this is a pipe another
// user made, waiting for the data to be written into it so they can read it.
func checkSpecial(st os.FileInfo) error {
	sys, ok := statOf(st)
	if !ok || int(sys.Uid) == euid() || sys.Uid == 0 {
		return nil
	}
	return ErrNotYours
}

// statOf returns what the system said about a file: its owner and links.
func statOf(st os.FileInfo) (*syscall.Stat_t, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return sys, ok
}

// setMode gives an open file mode, failing when it cannot: the data is about to
// be written into it, and a file left readable by others must not receive it.
func setMode(f *os.File, mode os.FileMode) error {
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("cannot restrict who can read it: %w", err)
	}
	return nil
}

// openRead opens a file to read it. It does not wait on a pipe for a writer,
// so a pipe is opened, seen not to be a regular file, and refused.
func openRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
