// Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build unix

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// actAsAnotherUser makes the writer believe it runs as a user who owns none of
// the test's files, which is how a file or link left by someone else looks.
// Links root owns are trusted, so under root every link here would be.
func actAsAnotherUser(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root: every file here would count as the system's")
	}
	real := os.Geteuid()
	euid = func() int { return real + 1 }
	t.Cleanup(func() { euid = os.Geteuid })
}

// writeFile makes a file holding body with exactly mode.
func writeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// mustHold fails unless path holds body.
func mustHold(t *testing.T, path, body string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Fatalf("%s holds %q, want %q", path, got, body)
	}
}

// mustMode fails unless path has exactly perm.
func mustMode(t *testing.T, path string, perm os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != perm {
		t.Fatalf("%s has mode %04o, want %04o", path, got, perm)
	}
}

// A new file is private, whatever the umask lets through.
func TestWriteCreatesAPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p")
	if err := Write(path, []byte("x")); err != nil {
		t.Fatal(err)
	}
	mustHold(t, path, "x")
	mustMode(t, path, 0o600)
}

// os.WriteFile applies its mode only when it creates a file, so a split over
// existing readable files left the new pieces readable by every user. An
// existing file of the user's is made private before it is written.
func TestWriteIsPrivateOverAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.1")
	writeFile(t, path, "an older, longer file", 0o644)
	if err := Write(path, []byte("a new piece")); err != nil {
		t.Fatal(err)
	}
	mustHold(t, path, "a new piece")
	mustMode(t, path, 0o600)
}

// A file another user owns at the output name, readable or writable by
// everyone, was written into with the chmod failure ignored, so the recovered
// data went to a file that user could read.
func TestWriteRefusesAFileAnotherUserOwns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovered.out")
	writeFile(t, path, "planted", 0o666)
	actAsAnotherUser(t)

	if err := Write(path, []byte("the secret")); !errors.Is(err, ErrNotYours) {
		t.Fatalf("Write = %v, want ErrNotYours", err)
	}
	mustHold(t, path, "planted")
}

// A symbolic link another user left at the output name was followed, so the
// write replaced whichever file it pointed at, one of the user's own.
func TestWriteRefusesALinkAnotherUserOwns(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "notes.txt")
	writeFile(t, target, "the user's own notes", 0o644)
	link := filepath.Join(dir, "recovered.out")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	actAsAnotherUser(t)

	if err := Write(link, []byte("the secret")); !errors.Is(err, ErrForeignLink) {
		t.Fatalf("Write = %v, want ErrForeignLink", err)
	}
	mustHold(t, target, "the user's own notes")
}

// A dangling link is refused as well, rather than creating its target, which
// could be in a folder the other user can read.
func TestWriteRefusesADanglingLinkAnotherUserOwns(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere", "key")
	if err := os.Mkdir(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "riven-key.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	actAsAnotherUser(t)

	if err := Write(link, []byte("private key")); !errors.Is(err, ErrForeignLink) {
		t.Fatalf("Write = %v, want ErrForeignLink", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("the link's target was created: %v", err)
	}
}

// A link the user made is theirs to use, as /dev/stdout is the system's,
// whether or not its target exists yet.
func TestWriteFollowsTheUsersOwnLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"created", "replaced"} {
		if err := Write(link, []byte(body)); err != nil {
			t.Fatal(err)
		}
		mustHold(t, target, body)
		mustMode(t, target, 0o600)
	}
}

// A hard link at the output name carried the write to the file it shares, which
// could be any file of the user's that another user linked from a shared folder
// on the same disk.
func TestWriteRefusesAHardLinkedFile(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "thesis.docx")
	writeFile(t, original, "years of work", 0o600)
	link := filepath.Join(dir, "recovered.out")
	if err := os.Link(original, link); err != nil {
		t.Skipf("hard links not supported here: %v", err)
	}

	if err := Write(link, []byte("the secret")); !errors.Is(err, ErrLinked) {
		t.Fatalf("Write = %v, want ErrLinked", err)
	}
	mustHold(t, original, "years of work")
}

// A device is written as before: there is nothing to replace or protect.
func TestWriteStillWritesToADevice(t *testing.T) {
	if err := Write(os.DevNull, []byte("discarded")); err != nil {
		t.Fatal(err)
	}
}

// WriteMode gives an existing file the mode asked for, past any umask, and
// replaces what it held.
func TestWriteModeSetsTheModeAskedFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "riven-key.pub")
	writeFile(t, path, "an older, longer public key", 0o600)
	if err := WriteMode(path, []byte("new key"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustHold(t, path, "new key")
	mustMode(t, path, 0o644)
}

// A pipe used to pass a check by name and then be read by name, so a file
// swapped between the two could hang the read on a pipe, or run it on through
// an endless device. The file opened is what is checked now, and a pipe is
// refused at once instead of waiting for a writer.
func TestReadRegularRefusesAPipeWithoutWaiting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "piece.1")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot make a pipe here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadRegular(path, 0)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("ReadRegular = %v, want a refusal of a file that is not regular", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ReadRegular waited on the pipe for a writer")
	}
}

// A link to an endless device is refused, not read until memory runs out.
func TestReadRegularRefusesALinkToADevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "piece.1")
	if err := os.Symlink("/dev/zero", path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(path, 0); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("ReadRegular = %v, want a refusal of a file that is not regular", err)
	}
}

// A key passed as --identity <(pass show riven.key) is a pipe, which a key read
// must take, while an endless device still costs no more than the limit.
func TestReadLimitedTakesAPipeAndBoundsADevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot make a pipe here: %v", err)
	}
	go func() {
		w, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		_, _ = w.Write([]byte("riven-x25519-private\n"))
		_ = w.Close()
	}()
	got, err := ReadLimited(path, 1024)
	if err != nil || string(got) != "riven-x25519-private\n" {
		t.Fatalf("ReadLimited of a pipe = %q, %v", got, err)
	}
	if _, err := ReadLimited("/dev/zero", 1024); err == nil || !strings.Contains(err.Error(), "more than 1024 bytes") {
		t.Fatalf("ReadLimited of /dev/zero = %v, want a refusal at the limit", err)
	}
}

// refusedQuickly runs write and fails the test if it blocks: a write that opens
// a pipe nobody reads would wait for ever.
func refusedQuickly(t *testing.T, write func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- write() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the write is waiting on the pipe instead of refusing it")
		return nil
	}
}

// readPipe reads what reaches a pipe until its writer closes it, as the user who
// planted it would, and hands it over once the test is done with the pipe.
func readPipe(t *testing.T, path string) <-chan []byte {
	t.Helper()
	r, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte, 1)
	t.Cleanup(func() { _ = r.Close() })
	go func() {
		var all []byte
		buf := make([]byte, 512)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			n, _ := r.Read(buf)
			all = append(all, buf[:n]...)
			time.Sleep(10 * time.Millisecond)
		}
		got <- all
	}()
	return got
}

// A pipe another user made at the name, with that user reading it, would hand
// them the data; it is refused, whether or not anyone is reading yet.
func TestWriteRefusesAPipeAnotherUserOwns(t *testing.T) {
	for _, reading := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "recovered.out")
		if err := syscall.Mkfifo(path, 0o666); err != nil {
			t.Skipf("cannot make a pipe here: %v", err)
		}
		var got <-chan []byte
		if reading {
			got = readPipe(t, path)
		}
		actAsAnotherUser(t)
		err := refusedQuickly(t, func() error { return Write(path, []byte("top secret")) })
		euid = os.Geteuid
		if !errors.Is(err, ErrNotYours) {
			t.Fatalf("Write into another user's pipe (reading: %v) = %v, want ErrNotYours", reading, err)
		}
		if got != nil {
			if b := <-got; len(b) != 0 {
				t.Fatalf("the pipe received %q", b)
			}
		}
	}
}

// The check that counts is made on what was opened: a pipe put at the name after
// the first look is refused all the same.
func TestCheckSpecialRefusesAPipeAnotherUserOwns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p")
	if err := syscall.Mkfifo(path, 0o666); err != nil {
		t.Skipf("cannot make a pipe here: %v", err)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSpecial(st); err != nil {
		t.Fatalf("checkSpecial of the user's own pipe = %v", err)
	}
	actAsAnotherUser(t)
	if err := checkSpecial(st); !errors.Is(err, ErrNotYours) {
		t.Fatalf("checkSpecial of another user's pipe = %v, want ErrNotYours", err)
	}
}

// A pipe the user made is theirs to send the data into, as -o >(gzip) does.
func TestWriteIntoTheUsersOwnPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot make a pipe here: %v", err)
	}
	got := readPipe(t, path)
	if err := refusedQuickly(t, func() error { return Write(path, []byte("for gzip")) }); err != nil {
		t.Fatalf("Write into the user's own pipe: %v", err)
	}
	if b := <-got; string(b) != "for gzip" {
		t.Fatalf("the pipe received %q, want the data", b)
	}
}

// A link the user made can lead on to a link they would not follow themselves.
// Each step is judged, so the write does not reach the file at the end.
func TestWriteJudgesEveryLinkInAChain(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "notes.txt")
	writeFile(t, victim, "the user's notes", 0o600)
	planted := filepath.Join(dir, "planted")
	if err := os.Symlink(victim, planted); err != nil {
		t.Fatal(err)
	}
	// A second name for the planted link is what someone without the user's
	// rights can make of it; a link with other names is not followed.
	second := filepath.Join(dir, "second")
	// linkat without AT_SYMLINK_FOLLOW names the link itself, where os.Link on
	// some systems would name the file it points to.
	if err := unix.Linkat(unix.AT_FDCWD, planted, unix.AT_FDCWD, second, 0); err != nil {
		t.Skipf("cannot give a link a second name here: %v", err)
	}
	if st, err := os.Lstat(second); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Skip("a second name here names the file, not the link")
	}
	out := filepath.Join(dir, "recovered.out")
	if err := os.Symlink("second", out); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{second, out} {
		if err := Write(path, []byte("top secret")); !errors.Is(err, ErrLinked) {
			t.Fatalf("Write through %s = %v, want ErrLinked", filepath.Base(path), err)
		}
	}
	mustHold(t, victim, "the user's notes")
}

// A chain of the user's own links, relative ones included, is followed to its end.
func TestWriteFollowsAChainOfTheUsersOwnLinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("keep/next", filepath.Join(dir, "first")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../final", filepath.Join(dir, "keep", "next")); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(dir, "first"), []byte("written")); err != nil {
		t.Fatal(err)
	}
	mustHold(t, filepath.Join(dir, "final"), "written")
	mustMode(t, filepath.Join(dir, "final"), 0o600)
}

func TestWriteStopsAtALinkLoop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink("loop", path); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("x")); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("Write through a link loop = %v, want ELOOP", err)
	}
}

// /dev/stdout is root's link to the process's own output, and stays writable.
func TestWriteThroughDevStdout(t *testing.T) {
	if _, err := os.Lstat("/dev/stdout"); err != nil {
		t.Skip("no /dev/stdout here")
	}
	if err := Write("/dev/stdout", nil); err != nil {
		t.Fatalf("Write to /dev/stdout: %v", err)
	}
}

func TestKernelObject(t *testing.T) {
	for target, want := range map[string]bool{
		"pipe:[1234]":          true,
		"socket:[99]":          true,
		"anon_inode:[eventfd]": true,
		"/tmp/out (deleted)":   true,
		"/dev/pts/3":           false,
		"next":                 false,
		"../final":             false,
		"a:b":                  false,
		"dir/pipe:[1]":         false,
	} {
		if got := kernelObject(target); got != want {
			t.Errorf("kernelObject(%q) = %v, want %v", target, got, want)
		}
	}
}
