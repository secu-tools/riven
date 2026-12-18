// Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build unix

package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/secu-tools/riven/internal/kem"
	"github.com/secu-tools/riven/internal/safefile"
)

// fileExists used os.Stat, which follows a link, so a link pointing nowhere
// read as nothing there: keygen went ahead and created the link's target, and
// the overwrite question was never asked.
func TestFileExistsCountsADanglingLink(t *testing.T) {
	link := filepath.Join(t.TempDir(), "out")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), link); err != nil {
		t.Fatal(err)
	}
	if !fileExists(link) {
		t.Fatal("a dangling link was taken for a free name")
	}
}

// keygen under -y refuses a dangling link at the private key's name rather
// than writing the key to wherever it points.
func TestKeygenRefusesADanglingLinkAtTheKeyName(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	target := filepath.Join(t.TempDir(), "collected.key")
	if err := os.Symlink(target, "riven-key.key"); err != nil {
		t.Fatal(err)
	}

	if err := cmdKeygen(&cliOptions{command: "keygen", yes: true}); err == nil {
		t.Fatal("keygen wrote through a link at the key's name")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("the private key reached the link's target: %v", err)
	}
}

// The recovered data is not written into a file that shares its contents with
// another name: that other file, perhaps one of the user's own documents, would
// be replaced by it.
func TestWriteRecoveredRefusesAHardLinkedFile(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "thesis.docx")
	if err := os.WriteFile(original, []byte("years of work"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "recovered.out")
	if err := os.Link(original, out); err != nil {
		t.Skipf("hard links not supported here: %v", err)
	}

	err := writeRecovered(&cliOptions{outDir: out, yes: true}, []byte("the secret"), "")
	if !errors.Is(err, safefile.ErrLinked) {
		t.Fatalf("writeRecovered = %v, want ErrLinked", err)
	}
	if got, _ := os.ReadFile(original); string(got) != "years of work" {
		t.Fatalf("the linked file now holds %q", got)
	}
}

// fifoHolding makes a named pipe at path and writes body into it once a reader
// opens it, as a shell does for <(command).
func fifoHolding(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot make a pipe here: %v", err)
	}
	go func() {
		w, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		_, _ = w.Write(body)
		_ = w.Close()
	}()
}

// Splitting <(tar -cz dir) reads a pipe: the input is the user's to name, and a
// check made for pieces read from shared folders must not refuse it.
func TestSplitInputCanBeAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stream")
	fifoHolding(t, path, []byte("streamed input"))
	in, err := readSplitInput(&cliOptions{files: []string{path}})
	if err != nil || string(in.data) != "streamed input" {
		t.Fatalf("readSplitInput = %q, %v", in.data, err)
	}
}

// --identity <(pass show riven.key) keeps a private key off the disk, so a key
// file can be a pipe.
func TestPrivateKeyCanBeAPipe(t *testing.T) {
	dir := t.TempDir()
	priv, err := kem.Generate(kem.Default())
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "k.key")
	if err := writePrivateKey(keyFile, priv); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(dir, "k.pipe")
	fifoHolding(t, pipe, body)
	got, err := readPrivateKey(pipe)
	if err != nil {
		t.Fatalf("readPrivateKey from a pipe: %v", err)
	}
	if !bytes.Equal(got.Public().Bytes(), priv.Public().Bytes()) {
		t.Fatal("the key read from the pipe is not the key written")
	}
}
