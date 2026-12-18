// Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// onTerminal makes standard output look like a terminal, or not, for the test.
func onTerminal(t *testing.T, terminal bool) {
	t.Helper()
	old := streamIsTerminal
	t.Cleanup(func() { streamIsTerminal = old })
	streamIsTerminal = func(f *os.File) bool { return terminal && f == os.Stdout }
}

func TestSafeForTerminal(t *testing.T) {
	cases := []struct {
		name string
		data string
		safe bool
	}{
		{"empty", "", true},
		{"a code", "123456", true},
		{"lines and tabs", "user\tpass\r\nnext line\n", true},
		{"international text", "pass: \u00e9t\u00e9 \u4e2d\u6587", true},
		{"a real replacement character", "\ufffd", true},
		{"escape sequence", "ok\x1b]0;title\x07", false},
		{"C1 control", "ok\u009b31m", false},
		{"nul byte", "a\x00b", false},
		{"delete", "a\x7fb", false},
		{"invalid UTF-8", "\xff\xfe", false},
	}
	for _, c := range cases {
		if got := safeForTerminal([]byte(c.data)); got != c.safe {
			t.Errorf("%s: safeForTerminal = %t, want %t", c.name, got, c.safe)
		}
	}
}

// combine -y printed whatever it rebuilt straight to a terminal, so a keyless
// set anyone can make could send the terminal escape sequences, as age 1.3.0
// stopped doing for its own output. Text still prints, -o - forces anything
// out, and a pipe gets the bytes exactly: that is the scripting contract.
func TestWriteRecoveredOnATerminal(t *testing.T) {
	cases := []struct {
		name     string
		terminal bool
		outDir   string
		data     string
		refused  bool
	}{
		{"binary refused on a terminal", true, "", "\x1b]52;c;cm0gLXJmIH4K\x07", true},
		{"text printed on a terminal", true, "", "123456", false},
		{"-o - forces binary out", true, "-", "\x00\x01\x02", false},
		{"a pipe gets binary", false, "", "\x1b\xff", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			onTerminal(t, c.terminal)
			var err error
			out := capture(t, func() {
				err = writeRecovered(&cliOptions{yes: true, outDir: c.outDir}, []byte(c.data), "")
			})
			if c.refused {
				if !errors.Is(err, errBinaryToTerminal) || out != "" {
					t.Fatalf("writeRecovered = %v and printed %q, want a refusal and nothing", err, out)
				}
				return
			}
			if err != nil || out != c.data {
				t.Fatalf("writeRecovered = %v and printed %q, want %q", err, out, c.data)
			}
		})
	}
}

// -o /dev/tty names the terminal rather than standard output, which only the
// opened file can show, so the check is made on the file opened.
func TestWriteRecoveredToATerminalByName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tty")
	old := streamIsTerminal
	t.Cleanup(func() { streamIsTerminal = old })
	streamIsTerminal = func(f *os.File) bool { return f.Name() == path }

	err := writeRecovered(&cliOptions{yes: true, outDir: path}, []byte("\x1b]52;c;cm0gLXJmIH4K\x07"), "")
	if !errors.Is(err, errBinaryToTerminal) {
		t.Fatalf("writeRecovered to a terminal by name = %v, want a refusal", err)
	}
	if got, _ := os.ReadFile(path); len(got) != 0 {
		t.Fatalf("the terminal was sent %q", got)
	}
	if err := writeRecovered(&cliOptions{yes: true, outDir: path}, []byte("123456"), ""); err != nil {
		t.Fatalf("writeRecovered of text to a terminal by name: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "123456" {
		t.Fatalf("the terminal was sent %q, want the text", got)
	}
}
