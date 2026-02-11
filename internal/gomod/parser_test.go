package gomod_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Drafteame/vulnerability-check-go/internal/gomod"
)

func TestParseGoMod_Basic(t *testing.T) {
	info, err := gomod.Parse("../../testdata/basic.go.mod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.ModulePath != "github.com/example/basic" {
		t.Errorf("module path = %q, want %q", info.ModulePath, "github.com/example/basic")
	}

	if info.GoVersion != "1.25" {
		t.Errorf("go version = %q, want %q", info.GoVersion, "1.25")
	}

	if got := len(info.Dependencies); got != 5 {
		t.Errorf("total deps = %d, want 5", got)
	}

	if got := len(info.DirectDeps()); got != 3 {
		t.Errorf("direct deps = %d, want 3", got)
	}

	if got := len(info.IndirectDeps()); got != 2 {
		t.Errorf("indirect deps = %d, want 2", got)
	}
}

func TestParseGoMod_DirectOnly(t *testing.T) {
	info, err := gomod.Parse("../../testdata/basic.go.mod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	direct := info.DirectDeps()
	if len(direct) != 3 {
		t.Fatalf("direct deps count = %d, want 3", len(direct))
	}

	// Verify none of the direct deps are indirect
	for _, d := range direct {
		if !d.Direct {
			t.Errorf("dep %q marked as indirect, expected direct", d.Path)
		}
	}

	// Verify indirect deps are excluded
	for _, d := range direct {
		if d.Path == "github.com/inconshreveable/mousetrap" || d.Path == "github.com/spf13/pflag" {
			t.Errorf("indirect dep %q should not be in direct list", d.Path)
		}
	}
}

func TestParseGoMod_AllDeps(t *testing.T) {
	info, err := gomod.Parse("../../testdata/basic.go.mod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	all := info.Dependencies
	if len(all) != 5 {
		t.Errorf("all deps count = %d, want 5", len(all))
	}

	// Verify we have both direct and indirect
	hasDirects := false
	hasIndirects := false
	for _, d := range all {
		if d.Direct {
			hasDirects = true
		} else {
			hasIndirects = true
		}
	}

	if !hasDirects {
		t.Error("expected at least one direct dependency")
	}
	if !hasIndirects {
		t.Error("expected at least one indirect dependency")
	}
}

func TestParseGoMod_FileNotFound(t *testing.T) {
	_, err := gomod.Parse("../../testdata/nonexistent.go.mod")
	if err == nil {
		t.Fatal("expected error for nonexistent file, got nil")
	}
}

func TestParseGoMod_InvalidContent(t *testing.T) {
	_, err := gomod.Parse("../../testdata/invalid.go.mod")
	if err == nil {
		t.Fatal("expected error for invalid go.mod content, got nil")
	}
}

func TestParseGoMod_EmptyRequire(t *testing.T) {
	info, err := gomod.Parse("../../testdata/empty.go.mod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.ModulePath != "github.com/example/empty" {
		t.Errorf("module path = %q, want %q", info.ModulePath, "github.com/example/empty")
	}

	if len(info.Dependencies) != 0 {
		t.Errorf("deps count = %d, want 0", len(info.Dependencies))
	}

	if len(info.DirectDeps()) != 0 {
		t.Errorf("direct deps count = %d, want 0", len(info.DirectDeps()))
	}
}

func TestParseGoMod_DirectoryInput(t *testing.T) {
	// Create a temp directory with a go.mod file
	tmpDir := t.TempDir()
	gomodContent := []byte(`module github.com/example/dirtest

go 1.25

require github.com/pkg/errors v0.9.1
`)
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), gomodContent, 0644); err != nil {
		t.Fatalf("failed to write test go.mod: %v", err)
	}

	info, err := gomod.Parse(tmpDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.ModulePath != "github.com/example/dirtest" {
		t.Errorf("module path = %q, want %q", info.ModulePath, "github.com/example/dirtest")
	}

	if len(info.Dependencies) != 1 {
		t.Errorf("deps count = %d, want 1", len(info.Dependencies))
	}
}

func TestParseGoMod_DirectoryWithoutGoMod(t *testing.T) {
	tmpDir := t.TempDir()

	_, err := gomod.Parse(tmpDir)
	if err == nil {
		t.Fatal("expected error for directory without go.mod, got nil")
	}
}

func TestParseGoMod_DependencyFields(t *testing.T) {
	info, err := gomod.Parse("../../testdata/basic.go.mod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Find a specific dependency and verify all fields
	var cobraDep *gomod.Dependency
	for i := range info.Dependencies {
		if info.Dependencies[i].Path == "github.com/spf13/cobra" {
			cobraDep = &info.Dependencies[i]
			break
		}
	}

	if cobraDep == nil {
		t.Fatal("expected to find github.com/spf13/cobra dependency")
	}

	if cobraDep.Version != "v1.8.0" {
		t.Errorf("cobra version = %q, want %q", cobraDep.Version, "v1.8.0")
	}

	if !cobraDep.Direct {
		t.Error("cobra should be a direct dependency")
	}
}

func TestIsStdlib(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"stdlib", true},
		{"toolchain", true},
		{"net/http", true},
		{"crypto/tls", true},
		{"github.com/spf13/cobra", false},
		{"golang.org/x/text", false},
		{"gorm.io/gorm", false},
		{"gopkg.in/yaml.v3", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := gomod.IsStdlib(tt.path)
			if got != tt.want {
				t.Errorf("IsStdlib(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}
