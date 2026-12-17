package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newExportCmd() *cobra.Command {
	var (
		severity  string
		module    string
		status    string
		formatStr string
		output    string
	)

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export findings to a file",
		Long:  "Export findings as JSON, SARIF, or CSV. Format is auto-detected from the output filename if not specified.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if output == "" {
				return fmt.Errorf("--output / -o is required")
			}

			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			eng, err := newEngine(cfg)
			if err != nil {
				return err
			}
			ctx := context.Background()

			q := core.FindingQuery{
				Source:   module,
				Severity: core.Severity(severity),
			}
			if status != "all" {
				q.Status = core.FindingStatus(status)
			}

			findings, err := eng.Store.ListFindings(ctx, q)
			if err != nil {
				return err
			}

			if formatStr == "" {
				formatStr = detectExportFormat(output)
			}

			f, err := os.Create(output)
			if err != nil {
				return fmt.Errorf("create output file: %w", err)
			}
			defer f.Close()

			switch formatStr {
			case "sarif":
				fmtr := &format.SARIFFormatter{W: f}
				if err := fmtr.FormatFindingList(findings); err != nil {
					return err
				}
			case "csv":
				fmtr := &format.CSVFormatter{W: f}
				if err := fmtr.FormatFindingList(findings); err != nil {
					return err
				}
			default:
				fmtr := &format.JSONFormatter{W: f}
				if err := fmtr.FormatFindingList(findings); err != nil {
					return err
				}
			}

			fmt.Fprintf(os.Stderr, "Exported %d findings to %s (%s)\n", len(findings), output, formatStr)
			return nil
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "", "output file path (required)")
	cmd.Flags().StringVarP(&formatStr, "format", "f", "", "output format (json, sarif, csv); auto-detected from filename if omitted")
	cmd.Flags().StringVar(&severity, "severity", "", "filter by severity")
	cmd.Flags().StringVar(&module, "module", "", "filter by source module")
	cmd.Flags().StringVar(&status, "status", "open", "filter by status (open, fixed, absent, suppressed, all)")

	return cmd
}

func detectExportFormat(path string) string {
	lower := strings.ToLower(filepath.Ext(path))
	switch lower {
	case ".sarif":
		return "sarif"
	case ".csv":
		return "csv"
	default:
		return "json"
	}
}
