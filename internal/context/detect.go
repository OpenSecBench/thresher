package context

import (
	"os"

	"github.com/opensecbench/thresher/internal/core"
)

func Detect() *core.RunContext {
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		return detectGitHub()
	}
	if os.Getenv("GITLAB_CI") == "true" {
		return detectGitLab()
	}
	if os.Getenv("JENKINS_URL") != "" {
		return detectJenkins()
	}
	if os.Getenv("CIRCLECI") == "true" {
		return detectCircleCI()
	}
	if os.Getenv("CI") == "true" {
		return &core.RunContext{
			Mode:    core.ModeCI,
			Trigger: core.TriggerManual,
		}
	}
	return &core.RunContext{
		Mode:    core.ModeLocal,
		Trigger: core.TriggerManual,
	}
}

func detectGitHub() *core.RunContext {
	rc := &core.RunContext{
		Mode:     core.ModeCI,
		Provider: "github",
		Ref:      os.Getenv("GITHUB_REF"),
		BaseRef:  os.Getenv("GITHUB_BASE_REF"),
		RunID:    os.Getenv("GITHUB_RUN_ID"),
		Metadata: make(map[string]string),
	}

	switch os.Getenv("GITHUB_EVENT_NAME") {
	case "pull_request", "pull_request_target":
		rc.Trigger = core.TriggerPullRequest
	case "push":
		rc.Trigger = core.TriggerPush
	case "schedule":
		rc.Trigger = core.TriggerSchedule
	case "create":
		if os.Getenv("GITHUB_REF_TYPE") == "tag" {
			rc.Trigger = core.TriggerTag
		} else {
			rc.Trigger = core.TriggerPush
		}
	default:
		rc.Trigger = core.TriggerManual
	}

	if v := os.Getenv("GITHUB_REPOSITORY"); v != "" {
		rc.Metadata["repository"] = v
	}
	if v := os.Getenv("GITHUB_ACTOR"); v != "" {
		rc.Metadata["actor"] = v
	}
	if v := os.Getenv("GITHUB_SHA"); v != "" {
		rc.Metadata["sha"] = v
	}
	if v := os.Getenv("GITHUB_PR_NUMBER"); v != "" {
		rc.Metadata["pr_number"] = v
	} else if v := os.Getenv("GITHUB_REF"); v != "" {
		rc.Metadata["ref"] = v
	}

	if len(rc.Metadata) == 0 {
		rc.Metadata = nil
	}
	return rc
}

func detectGitLab() *core.RunContext {
	rc := &core.RunContext{
		Mode:     core.ModeCI,
		Provider: "gitlab",
		Ref:      os.Getenv("CI_COMMIT_REF_NAME"),
		RunID:    os.Getenv("CI_PIPELINE_ID"),
		Metadata: make(map[string]string),
	}

	switch os.Getenv("CI_PIPELINE_SOURCE") {
	case "merge_request_event":
		rc.Trigger = core.TriggerPullRequest
		rc.BaseRef = os.Getenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME")
	case "push":
		rc.Trigger = core.TriggerPush
	case "schedule":
		rc.Trigger = core.TriggerSchedule
	default:
		rc.Trigger = core.TriggerManual
	}

	if v := os.Getenv("CI_PROJECT_PATH"); v != "" {
		rc.Metadata["repository"] = v
	}
	if v := os.Getenv("CI_COMMIT_SHA"); v != "" {
		rc.Metadata["sha"] = v
	}
	if v := os.Getenv("CI_MERGE_REQUEST_IID"); v != "" {
		rc.Metadata["mr_iid"] = v
	}

	if len(rc.Metadata) == 0 {
		rc.Metadata = nil
	}
	return rc
}

func detectJenkins() *core.RunContext {
	rc := &core.RunContext{
		Mode:     core.ModeCI,
		Provider: "jenkins",
		RunID:    os.Getenv("BUILD_NUMBER"),
		Metadata: make(map[string]string),
	}

	if os.Getenv("CHANGE_ID") != "" {
		rc.Trigger = core.TriggerPullRequest
		rc.Ref = os.Getenv("CHANGE_BRANCH")
		rc.BaseRef = os.Getenv("CHANGE_TARGET")
		rc.Metadata["change_id"] = os.Getenv("CHANGE_ID")
	} else {
		rc.Trigger = core.TriggerPush
		rc.Ref = os.Getenv("GIT_BRANCH")
	}

	if len(rc.Metadata) == 0 {
		rc.Metadata = nil
	}
	return rc
}

func detectCircleCI() *core.RunContext {
	rc := &core.RunContext{
		Mode:     core.ModeCI,
		Provider: "circleci",
		Ref:      os.Getenv("CIRCLE_BRANCH"),
		RunID:    os.Getenv("CIRCLE_BUILD_NUM"),
		Metadata: make(map[string]string),
	}

	if os.Getenv("CIRCLE_PULL_REQUEST") != "" {
		rc.Trigger = core.TriggerPullRequest
		rc.Metadata["pr_url"] = os.Getenv("CIRCLE_PULL_REQUEST")
	} else {
		rc.Trigger = core.TriggerPush
	}

	if v := os.Getenv("CIRCLE_PROJECT_REPONAME"); v != "" {
		rc.Metadata["repository"] = v
	}
	if v := os.Getenv("CIRCLE_SHA1"); v != "" {
		rc.Metadata["sha"] = v
	}

	if len(rc.Metadata) == 0 {
		rc.Metadata = nil
	}
	return rc
}
