package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newFindingsCmd() *cobra.Command {
	var (
		severity  string
		module    string
		status    string
		formatStr string
		labelFlags []string
		tagFlags   []string
	)

	cmd := &cobra.Command{
		Use:   "findings",
		Short: "List and manage findings",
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

			filterLabels, err := parseLabels(labelFlags)
			if err != nil {
				return err
			}

			q := core.FindingQuery{
				Source:   module,
				Severity: core.Severity(severity),
				Labels:   filterLabels,
				Tags:     tagFlags,
			}
			if status != "all" {
				q.Status = core.FindingStatus(status)
			}

			findings, err := eng.Store.ListFindings(ctx, q)
			if err != nil {
				return err
			}

			switch formatStr {
			case "json":
				f := &format.JSONFormatter{W: os.Stdout}
				return f.FormatFindingList(findings)
			case "csv":
				f := &format.CSVFormatter{W: os.Stdout}
				return f.FormatFindingList(findings)
			case "sarif":
				f := &format.SARIFFormatter{W: os.Stdout}
				return f.FormatFindingList(findings)
			default:
				f := &format.TextFormatter{W: os.Stdout}
				f.FormatFindingList(findings)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&severity, "severity", "", "filter by severity (critical, high, medium, low, info)")
	cmd.Flags().StringVar(&module, "module", "", "filter by source module")
	cmd.Flags().StringVar(&status, "status", "open", "filter by status (open, fixed, not_reproduced, absent, suppressed, dismissed, all)")
	cmd.Flags().StringVarP(&formatStr, "format", "f", "text", "output format (text, json, csv, sarif)")
	cmd.Flags().StringArrayVar(&labelFlags, "label", nil, "filter by label (key=value), repeatable")
	cmd.Flags().StringArrayVar(&tagFlags, "tag", nil, "filter by tag, repeatable")

	cmd.AddCommand(newSuppressCmd())
	cmd.AddCommand(newDiffCmd())

	return cmd
}

func newSuppressCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "suppress <finding-id>",
		Short: "Suppress a finding",
		Args:  cobra.ExactArgs(1),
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

			findingID := args[0]

			allFindings, err := eng.Store.ListFindings(ctx, core.FindingQuery{})
			if err != nil {
				return err
			}

			var found *core.Finding
			for i := range allFindings {
				if allFindings[i].ID == findingID || (len(allFindings[i].ID) >= len(findingID) && allFindings[i].ID[:len(findingID)] == findingID) {
					found = &allFindings[i]
					break
				}
			}

			if found == nil {
				return fmt.Errorf("finding not found: %s", findingID)
			}

			found.Status = core.FindingSuppressed
			if err := eng.Store.WriteFinding(ctx, *found); err != nil {
				return err
			}

			fmt.Printf("Suppressed finding %s: %s\n", found.ID, found.Title)
			return nil
		},
	}
}
