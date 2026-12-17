package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newChunksCmd() *cobra.Command {
	var output string

	cmd := &cobra.Command{
		Use:   "chunks",
		Short: "Show chunk decomposition and coverage",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			eng, err := newEngine(cfg)
			if err != nil {
				return err
			}
			ctx := context.Background()

			cov, err := eng.CheckCoverage(ctx)
			if err != nil {
				return fmt.Errorf("check coverage: %w", err)
			}

			if output == "json" {
				f := &format.JSONFormatter{W: os.Stdout}
				return f.FormatChunkCoverage(cov.Chunks, cov.AllFiles, cov.Covered, cov.Uncovered, cov.Overlaps)
			}

			fmt.Printf("Chunks: %d\n", len(cov.Chunks))
			for _, ch := range cov.Chunks {
				fmt.Printf("  %-20s %d files  hash=%s\n", ch.Name, len(ch.Files), ch.Hash[:12])
			}

			fmt.Printf("\nFiles: %d total, %d covered", len(cov.AllFiles), len(cov.Covered))
			if len(cov.Uncovered) > 0 {
				fmt.Printf(", %d UNCOVERED", len(cov.Uncovered))
			}
			fmt.Println()

			if len(cov.Uncovered) > 0 {
				fmt.Println("\nUncovered files:")
				for _, f := range cov.Uncovered {
					fmt.Printf("  %s\n", f)
				}
			}

			if len(cov.Overlaps) > 0 {
				fmt.Println("\nOverlapping files (in multiple chunks):")
				for f, names := range cov.Overlaps {
					fmt.Printf("  %s -> %v\n", f, names)
				}
			}

			if len(cov.Uncovered) == 0 && len(cov.Overlaps) == 0 {
				fmt.Println("\nCoverage: OK (all files in exactly one chunk)")
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format (text, json)")

	return cmd
}
