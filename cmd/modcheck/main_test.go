package main

import (
	"bytes"
	"strings"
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

func TestCLI_Help(t *testing.T) {
	cmd := newRootCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"--help"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "modcheck") {
		t.Error("expected help to contain 'modcheck'")
	}
	if !strings.Contains(output, "--indirect") {
		t.Error("expected help to contain '--indirect' flag")
	}
	if !strings.Contains(output, "--deep") {
		t.Error("expected help to contain '--deep' flag")
	}
	if !strings.Contains(output, "--no-color") {
		t.Error("expected help to contain '--no-color' flag")
	}
}
