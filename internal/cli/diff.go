package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func newDiffCmd() *cobra.Command {
	var formatStr string

	cmd := &cobra.Command{
		Use:   "diff [before-snapshot] [after-snapshot]",
		Short: "Show new and fixed findings between snapshots",
		Long:  "Compare two snapshots and report which findings are new, fixed, or unchanged. With no arguments, compares the two most recent snapshots.",
		Args:  cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			eng, err := newEngine(cfg)
			if err != nil {
				return err
			}
			ctx := cmd.Context()

			if len(args) == 2 {
				diff, err := eng.DiffSnapshots(ctx, args[0], args[1])
				if err != nil {
					return err
				}
				return printDiff(diff, args[0], args[1], formatStr)
			}

			diff, beforeID, afterID, err := eng.DiffLatest(ctx)
			if err != nil {
				return err
			}
			if diff == nil {
				fmt.Fprintln(os.Stderr, "Need at least 2 snapshots to diff.")
				return nil
			}
			return printDiff(diff, beforeID, afterID, formatStr)
		},
	}

	cmd.Flags().StringVarP(&formatStr, "format", "f", "text", "output format (text, json)")

	return cmd
}

func printDiff(diff any, beforeID, afterID, formatStr string) error {
	type findingDiff interface {
		getNew() int
		getFixed() int
	}

	if formatStr == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(diff)
	}

	type diffReport struct {
		New       []struct{ Severity, Title, File string }
		Fixed     []struct{ Severity, Title, File string }
		Unchanged int
	}

	// Use reflection-free approach via re-marshal
	data, _ := json.Marshal(diff)
	var parsed struct {
		New       []struct {
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Location *struct {
				File string `json:"file"`
			} `json:"location"`
		} `json:"new"`
		Fixed []struct {
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Location *struct {
				File string `json:"file"`
			} `json:"location"`
		} `json:"fixed"`
		Unchanged []json.RawMessage `json:"unchanged"`
	}
	json.Unmarshal(data, &parsed)

	fmt.Printf("Diff: %s → %s\n\n", beforeID[:12], afterID[:12])

	if len(parsed.New) > 0 {
		fmt.Printf("New findings (%d):\n", len(parsed.New))
		for _, f := range parsed.New {
			file := ""
			if f.Location != nil {
				file = "  " + f.Location.File
			}
			fmt.Printf("  + [%s] %s%s\n", f.Severity, f.Title, file)
		}
		fmt.Println()
	}

	if len(parsed.Fixed) > 0 {
		fmt.Printf("Fixed findings (%d):\n", len(parsed.Fixed))
		for _, f := range parsed.Fixed {
			file := ""
			if f.Location != nil {
				file = "  " + f.Location.File
			}
			fmt.Printf("  - [%s] %s%s\n", f.Severity, f.Title, file)
		}
		fmt.Println()
	}

	fmt.Printf("Summary: %d new, %d fixed, %d unchanged\n", len(parsed.New), len(parsed.Fixed), len(parsed.Unchanged))
	return nil
}
