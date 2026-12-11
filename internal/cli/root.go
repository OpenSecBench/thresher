package cli

import (
	"github.com/spf13/cobra"
)

var (
	cfgFile string
)

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scanner",
		Short: "Modular analysis runner for code repositories",
		Long:  "A focused CLI tool for running analysis modules on code repos and tracking the resulting artifacts.",
		SilenceUsage: true,
	}

	cmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default: scanner.yaml)")

	cmd.AddCommand(newInitCmd())
	cmd.AddCommand(newScanCmd())
	cmd.AddCommand(newFindingsCmd())
	cmd.AddCommand(newArtifactsCmd())
	cmd.AddCommand(newEventsCmd())
	cmd.AddCommand(newSnapshotsCmd())
	cmd.AddCommand(newManifestCmd())
	cmd.AddCommand(newImportCmd())
	cmd.AddCommand(newConfigCmd())
	cmd.AddCommand(newStatusCmd())
	cmd.AddCommand(newVersionCmd())

	return cmd
}

func Execute() error {
	return newRootCmd().Execute()
}
