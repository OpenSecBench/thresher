package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensecbench/scanner/internal/store/fs"
	"github.com/spf13/cobra"
)

func ensureGitignore(storeDir string) {
	entry := storeDir + "/"
	gitignore := ".gitignore"

	data, err := os.ReadFile(gitignore)
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == entry || strings.TrimSpace(line) == storeDir {
				return
			}
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		data = append(data, []byte(entry+"\n")...)
		os.WriteFile(gitignore, data, 0644)
		return
	}
	os.WriteFile(gitignore, []byte(entry+"\n"), 0644)
}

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
			configPath := cfgFile
			if configPath == "" {
				configPath = "scanner.yaml"
			}
			if _, err := os.Stat(configPath); err == nil {
				return fmt.Errorf("%s already exists", configPath)
			}

			if err := os.WriteFile(configPath, []byte(defaultConfig), 0644); err != nil {
				return fmt.Errorf("write config: %w", err)
			}

			storeDir := filepath.Join(".", ".scanner")
			store := fs.New(storeDir)

			cwd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("get working directory: %w", err)
			}
			targetName := filepath.Base(cwd)

			if err := store.Init(targetName); err != nil {
				return fmt.Errorf("init store: %w", err)
			}

			ensureGitignore(storeDir)

			fmt.Println("Initialized scanner config and store")
			fmt.Printf("  Config: %s\n", configPath)
			fmt.Printf("  Store:  %s\n", storeDir)
			return nil
		},
	}
}
