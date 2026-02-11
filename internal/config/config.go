package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds the complete configuration for modcheck.
type Config struct {
	// Ignore is a list of module paths to skip during analysis.
	Ignore []string `yaml:"ignore"`

	// StaleThreshold is the duration string for staleness (e.g., "2y", "6m").
	StaleThreshold string `yaml:"stale_threshold"`

	// WarningThreshold is the duration string for warning (e.g., "1y").
	WarningThreshold string `yaml:"warning_threshold"`

	// Indirect controls whether indirect dependencies are included.
	Indirect bool `yaml:"indirect"`
}

// DefaultConfig returns the default configuration.
func DefaultConfig() Config {
	return Config{
		StaleThreshold:   "2y",
		WarningThreshold: "1y",
	}
}

// LoadFromFile reads and parses a YAML configuration file.
// Returns the default config if the file doesn't exist.
func LoadFromFile(path string) (Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path) //nolint:gosec // path is a user-provided config file path
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("reading config file: %w", err)
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing config file: %w", err)
	}

	return cfg, nil
}

// ParseStaleThreshold parses the stale threshold string into a time.Duration.
func (c Config) ParseStaleThreshold() (time.Duration, error) {
	return parseDurationString(c.StaleThreshold)
}

// ParseWarningThreshold parses the warning threshold string into a time.Duration.
func (c Config) ParseWarningThreshold() (time.Duration, error) {
	return parseDurationString(c.WarningThreshold)
}

// IsIgnored returns true if the given module path should be ignored.
func (c Config) IsIgnored(modulePath string) bool {
	for _, pattern := range c.Ignore {
		if pattern == modulePath {
			return true
		}
		// Support glob-like prefix matching with trailing *
		if strings.HasSuffix(pattern, "*") {
			prefix := strings.TrimSuffix(pattern, "*")
			if strings.HasPrefix(modulePath, prefix) {
				return true
			}
		}
	}
	return false
}

// durationRegex matches duration strings like "2y", "6m", "2y3m", "1y6m".
var durationRegex = regexp.MustCompile(`^(?:(\d+)y)?(?:(\d+)m)?(?:(\d+)d)?$`)

// parseDurationString parses a human-friendly duration string.
// Supports: "2y" (2 years), "6m" (6 months), "2y3m" (2 years 3 months), "30d" (30 days).
func parseDurationString(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("empty duration string")
	}

	matches := durationRegex.FindStringSubmatch(s)
	if matches == nil {
		return 0, fmt.Errorf("invalid duration format %q (expected e.g., 2y, 6m, 2y3m, 30d)", s)
	}

	var total time.Duration

	if matches[1] != "" {
		years, _ := strconv.Atoi(matches[1])
		total += time.Duration(years) * 365 * 24 * time.Hour
	}

	if matches[2] != "" {
		months, _ := strconv.Atoi(matches[2])
		total += time.Duration(months) * 30 * 24 * time.Hour
	}

	if matches[3] != "" {
		days, _ := strconv.Atoi(matches[3])
		total += time.Duration(days) * 24 * time.Hour
	}

	if total == 0 {
		return 0, fmt.Errorf("duration %q resolves to zero", s)
	}

	return total, nil
}
