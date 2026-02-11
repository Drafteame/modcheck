package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Drafteame/vulnerability-check-go/internal/gomod"
)

// version is set at build time via ldflags.
var version = "dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	var (
		indirect bool
		deep     bool
	)

	cmd := &cobra.Command{
		Use:   "modcheck [path]",
		Short: "Check Go dependencies for vulnerabilities and maintenance health",
		Long: `modcheck analyzes your Go project's dependencies for known vulnerabilities
and evaluates their maintenance health by checking for archived repositories,
stale releases, and community activity.

By default, it reads the go.mod file in the current directory. You can pass
a path to a go.mod file or a directory containing one.`,
		Args:    cobra.MaximumNArgs(1),
		Version: version,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) > 0 {
				path = args[0]
			}

			return run(cmd, path, indirect, deep)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.Flags().BoolVar(&indirect, "indirect", false, "Include indirect (transitive) dependencies")
	cmd.Flags().BoolVar(&deep, "deep", false, "Run govulncheck for call-graph analysis (requires project source)")

	return cmd
}

func run(cmd *cobra.Command, path string, indirect bool, _ bool) error {
	modInfo, err := gomod.Parse(path)
	if err != nil {
		return fmt.Errorf("failed to parse go.mod: %w", err)
	}

	deps := modInfo.Dependencies
	if !indirect {
		deps = modInfo.DirectDeps()
	}

	// Placeholder output until report renderer is built in Milestone 4
	fmt.Fprintf(cmd.OutOrStdout(), "Module: %s\n", modInfo.ModulePath)
	fmt.Fprintf(cmd.OutOrStdout(), "Go: %s | Dependencies: %d (direct: %d, indirect: %d)\n",
		modInfo.GoVersion,
		len(deps),
		len(modInfo.DirectDeps()),
		len(modInfo.IndirectDeps()),
	)

	return nil
}
