package gomod

// Dependency represents a single Go module dependency extracted from a go.mod file.
type Dependency struct {
	// Path is the module path (e.g., "github.com/spf13/cobra").
	Path string

	// Version is the module version (e.g., "v1.8.0").
	Version string

	// Direct indicates whether this is a direct dependency (true) or indirect/transitive (false).
	Direct bool
}

// ModuleInfo holds metadata about the Go module itself, as declared in go.mod.
type ModuleInfo struct {
	// ModulePath is the module's own import path (e.g., "github.com/Drafteame/api").
	ModulePath string

	// GoVersion is the Go version declared in go.mod (e.g., "1.25").
	GoVersion string

	// Dependencies is the list of all dependencies parsed from the require blocks.
	Dependencies []Dependency
}

// DirectDeps returns only the direct dependencies.
func (m *ModuleInfo) DirectDeps() []Dependency {
	var direct []Dependency
	for _, d := range m.Dependencies {
		if d.Direct {
			direct = append(direct, d)
		}
	}
	return direct
}

// IndirectDeps returns only the indirect (transitive) dependencies.
func (m *ModuleInfo) IndirectDeps() []Dependency {
	var indirect []Dependency
	for _, d := range m.Dependencies {
		if !d.Direct {
			indirect = append(indirect, d)
		}
	}
	return indirect
}
