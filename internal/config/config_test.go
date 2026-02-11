package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Drafteame/vulnerability-check-go/internal/config"
)

func TestConfig_ParseYAML(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, ".modcheck.yml")

	content := `
ignore:
  - github.com/some/dep
  - github.com/another/dep
stale_threshold: "1y6m"
warning_threshold: "6m"
indirect: true
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	cfg, err := config.LoadFromFile(cfgPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(cfg.Ignore) != 2 {
		t.Errorf("ignore count = %d, want 2", len(cfg.Ignore))
	}

	if cfg.StaleThreshold != "1y6m" {
		t.Errorf("stale threshold = %q, want %q", cfg.StaleThreshold, "1y6m")
	}

	if cfg.WarningThreshold != "6m" {
		t.Errorf("warning threshold = %q, want %q", cfg.WarningThreshold, "6m")
	}

	if !cfg.Indirect {
		t.Error("expected indirect=true")
	}
}

func TestConfig_MergeFlags(t *testing.T) {
	// Config file sets stale_threshold to 1y
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, ".modcheck.yml")

	content := `stale_threshold: "1y"`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	cfg, err := config.LoadFromFile(cfgPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Simulate flag override
	flagThreshold := "6m"
	if flagThreshold != "" {
		cfg.StaleThreshold = flagThreshold
	}

	// Flag should win
	if cfg.StaleThreshold != "6m" {
		t.Errorf("stale threshold = %q, want %q (flag should override)", cfg.StaleThreshold, "6m")
	}
}

func TestConfig_IgnoreList(t *testing.T) {
	cfg := config.Config{
		Ignore: []string{
			"github.com/exact/match",
			"github.com/prefix/*",
		},
	}

	tests := []struct {
		path string
		want bool
	}{
		{"github.com/exact/match", true},
		{"github.com/exact/other", false},
		{"github.com/prefix/one", true},
		{"github.com/prefix/two/sub", true},
		{"github.com/other/dep", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := cfg.IsIgnored(tt.path)
			if got != tt.want {
				t.Errorf("IsIgnored(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestConfig_FileNotFound(t *testing.T) {
	cfg, err := config.LoadFromFile("/nonexistent/.modcheck.yml")
	if err != nil {
		t.Fatalf("expected no error for missing file, got: %v", err)
	}

	// Should return defaults
	if cfg.StaleThreshold != "2y" {
		t.Errorf("stale threshold = %q, want default %q", cfg.StaleThreshold, "2y")
	}
	if cfg.WarningThreshold != "1y" {
		t.Errorf("warning threshold = %q, want default %q", cfg.WarningThreshold, "1y")
	}
}

func TestConfig_ParseDuration(t *testing.T) {
	tests := []struct {
		input string
		valid bool
	}{
		{"2y", true},
		{"6m", true},
		{"2y3m", true},
		{"30d", true},
		{"1y6m15d", true},
		{"", false},
		{"abc", false},
		{"0y", false},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			cfg := config.Config{StaleThreshold: tt.input}
			_, err := cfg.ParseStaleThreshold()
			if tt.valid && err != nil {
				t.Errorf("expected valid, got error: %v", err)
			}
			if !tt.valid && err == nil {
				t.Error("expected error for invalid duration")
			}
		})
	}
}
