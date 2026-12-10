package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

const defaultConfig = `target:
  path: .

modules: []
  # - name: example
  #   command: scanner-example
`

func newInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize scanner config and artifact store",
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath := "scanner.yaml"
			if _, err := os.Stat(configPath); err == nil {
				return fmt.Errorf("%s already exists", configPath)
			}

			if err := os.WriteFile(configPath, []byte(defaultConfig), 0644); err != nil {
				return fmt.Errorf("write config: %w", err)
			}

			storeDir := filepath.Join(".", ".scanner")
			dirs := []string{
				storeDir,
				filepath.Join(storeDir, "artifacts"),
				filepath.Join(storeDir, "findings"),
				filepath.Join(storeDir, "events"),
				filepath.Join(storeDir, "snapshots"),
			}
			for _, d := range dirs {
				if err := os.MkdirAll(d, 0755); err != nil {
					return fmt.Errorf("create directory %s: %w", d, err)
				}
			}

			fmt.Println("Initialized scanner config and store")
			fmt.Printf("  Config: %s\n", configPath)
			fmt.Printf("  Store:  %s\n", storeDir)
			return nil
		},
	}
}
