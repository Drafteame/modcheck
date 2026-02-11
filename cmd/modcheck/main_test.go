package main

import (
	"bytes"
	"testing"
)

func TestCLI_Version(t *testing.T) {
	cmd := newRootCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"--version"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("expected version output, got empty string")
	}
}

func TestCLI_NoArgs_NoGoMod(t *testing.T) {
	// Run in a temp directory that has no go.mod
	tmpDir := t.TempDir()

	cmd := newRootCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{tmpDir})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when no go.mod exists, got nil")
	}
}

func TestCLI_WithValidGoMod(t *testing.T) {
	cmd := newRootCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"../../testdata/basic.go.mod"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("expected output, got empty string")
	}
}
