package gomod

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/modfile"
)

// Parse reads and parses a go.mod file at the given path.
// The path can be either a direct path to a go.mod file or a directory containing one.
// Returns a ModuleInfo with all dependencies extracted.
func Parse(path string) (*ModuleInfo, error) {
	gomodPath, err := resolveGoModPath(path)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(gomodPath) //nolint:gosec // gomodPath is resolved from user-provided CLI arg
	if err != nil {
		return nil, fmt.Errorf("reading go.mod: %w", err)
	}

	return parseGoMod(data, gomodPath)
}

// resolveGoModPath resolves the given path to an actual go.mod file path.
// If path points to a directory, it looks for go.mod inside it.
// If path points to a file, it uses it directly.
func resolveGoModPath(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("path not found: %s", path)
		}
		return "", fmt.Errorf("accessing path: %w", err)
	}

	if info.IsDir() {
		gomodPath := filepath.Join(path, "go.mod")
		if _, err := os.Stat(gomodPath); err != nil {
			if os.IsNotExist(err) {
				return "", fmt.Errorf("no go.mod found in directory: %s", path)
			}
			return "", fmt.Errorf("accessing go.mod: %w", err)
		}
		return gomodPath, nil
	}

	return path, nil
}

// parseGoMod parses go.mod content into a ModuleInfo.
func parseGoMod(data []byte, filename string) (*ModuleInfo, error) {
	f, err := modfile.Parse(filename, data, nil)
	if err != nil {
		return nil, fmt.Errorf("parsing go.mod: %w", err)
	}

	info := &ModuleInfo{
		GoVersion: f.Go.Version,
	}

	if f.Module != nil {
		info.ModulePath = f.Module.Mod.Path
	}

	for _, req := range f.Require {
		dep := Dependency{
			Path:    req.Mod.Path,
			Version: req.Mod.Version,
			Direct:  !req.Indirect,
		}
		info.Dependencies = append(info.Dependencies, dep)
	}

	return info, nil
}

// IsStdlib returns true if the given module path belongs to the Go standard library
// or the Go toolchain itself.
func IsStdlib(modulePath string) bool {
	// The stdlib module path in vulnerability databases is "stdlib"
	if modulePath == "stdlib" {
		return true
	}

	// The Go toolchain itself
	if modulePath == "toolchain" {
		return true
	}

	// Standard library packages don't have a dot in the first path element
	// (e.g., "net/http", "crypto/tls"), but this check is for module paths
	// in go.mod which always have a domain prefix for external deps.
	firstElem := modulePath
	if i := strings.Index(modulePath, "/"); i >= 0 {
		firstElem = modulePath[:i]
	}

	return !strings.Contains(firstElem, ".")
}
