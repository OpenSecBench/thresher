package cli

import (
	"github.com/spf13/cobra"
)

var (
	cfgFile string
	verbose bool
	debug   bool
)

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "thresher",
		Short: "Modular analysis runner for code repositories",
		Long:  "A focused CLI tool for running analysis modules on code repos and tracking the resulting artifacts.",
		SilenceUsage:  true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			setupLogger()
		},
	}

	cmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default: thresher.yaml)")
	cmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose output")
	cmd.PersistentFlags().BoolVar(&debug, "debug", false, "debug output")
	cmd.PersistentFlags().StringVar(&logFormat, "log-format", "text", "log output format (text, json)")

	cmd.AddCommand(newInitCmd())
	cmd.AddCommand(newScanCmd())
	cmd.AddCommand(newFindingsCmd())
	cmd.AddCommand(newArtifactsCmd())
	cmd.AddCommand(newEventsCmd())
	cmd.AddCommand(newSnapshotsCmd())
	cmd.AddCommand(newManifestCmd())
	cmd.AddCommand(newImportCmd())
	cmd.AddCommand(newExportCmd())
	cmd.AddCommand(newConfigCmd())
	cmd.AddCommand(newGCCmd())
	cmd.AddCommand(newChunksCmd())
	cmd.AddCommand(newBaselineCmd())
	cmd.AddCommand(newCompletionCmd())
	cmd.AddCommand(newStatusCmd())
	cmd.AddCommand(newVersionCmd())

	return cmd
}

func Execute() error {
	return newRootCmd().Execute()
}
