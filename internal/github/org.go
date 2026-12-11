package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxPages = 50

type Repo struct {
	Name     string `json:"name"`
	FullName string `json:"full_name"`
	CloneURL string `json:"clone_url"`
	SSHURL   string `json:"ssh_url"`
	Private  bool   `json:"private"`
	Archived bool   `json:"archived"`
	Fork     bool   `json:"fork"`
	Language string `json:"language"`
}

type ListOpts struct {
	Token          string
	IncludeArchived bool
	IncludeForks    bool
}

func ListOrgRepos(ctx context.Context, org string, opts ListOpts) ([]Repo, error) {
	var all []Repo
	page := 1

	for page <= maxPages {
		url := fmt.Sprintf("https://api.github.com/orgs/%s/repos?per_page=100&page=%d&type=all", org, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		if opts.Token != "" {
			req.Header.Set("Authorization", "Bearer "+opts.Token)
		}

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("list repos for %s: %w", org, err)
		}

		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("GitHub API: %s", resp.Status)
		}

		var repos []Repo
		limited := io.LimitReader(resp.Body, 10*1024*1024)
		if err := json.NewDecoder(limited).Decode(&repos); err != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("decode response: %w", err)
		}
		resp.Body.Close()

		if len(repos) == 0 {
			break
		}

		for _, r := range repos {
			if r.Archived && !opts.IncludeArchived {
				continue
			}
			if r.Fork && !opts.IncludeForks {
				continue
			}
			all = append(all, r)
		}

		page++
	}

	return all, nil
}

func ParseOrgTarget(target string) (org string, ok bool) {
	if strings.HasPrefix(target, "github:") {
		return strings.TrimPrefix(target, "github:"), true
	}
	return "", false
}
