// Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These run on every system, Windows included, where the owner and link checks
// do not apply but creating, replacing and reading still go through this code.

func TestWriteCreatesThenReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.1")
	for _, body := range []string{"a first, longer piece", "a second"} {
		if err := Write(path, []byte(body)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != body {
			t.Fatalf("the file holds %q, want %q", got, body)
		}
	}
}

func TestWriteRefusesADirectory(t *testing.T) {
	if err := Write(t.TempDir(), []byte("x")); err == nil {
		t.Fatal("Write over a directory succeeded")
	}
}

func TestReadRegularReadsAndLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("twelve bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRegular(path, 12)
	if err != nil || string(got) != "twelve bytes" {
		t.Fatalf("ReadRegular = %q, %v", got, err)
	}
	if _, err := ReadRegular(path, 11); err == nil || !strings.Contains(err.Error(), "limit 11") {
		t.Fatalf("ReadRegular past its limit = %v, want a refusal", err)
	}
	if _, err := ReadRegular(filepath.Dir(path), 0); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("ReadRegular of a directory = %v, want a refusal", err)
	}
}

func TestReadLimitedReadsAndLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(path, []byte("twelve bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadLimited(path, 12)
	if err != nil || string(got) != "twelve bytes" {
		t.Fatalf("ReadLimited = %q, %v", got, err)
	}
	if _, err := ReadLimited(path, 11); err == nil || !strings.Contains(err.Error(), "more than 11 bytes") {
		t.Fatalf("ReadLimited past its limit = %v, want a refusal", err)
	}
}
