package context

import (
	"os"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func clearCIEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "CIRCLECI",
		"GITHUB_EVENT_NAME", "GITHUB_REF", "GITHUB_BASE_REF", "GITHUB_RUN_ID",
		"GITHUB_REPOSITORY", "GITHUB_ACTOR", "GITHUB_SHA", "GITHUB_PR_NUMBER",
		"GITHUB_REF_TYPE",
		"CI_PIPELINE_SOURCE", "CI_COMMIT_REF_NAME", "CI_PIPELINE_ID",
		"CI_PROJECT_PATH", "CI_COMMIT_SHA", "CI_MERGE_REQUEST_IID",
		"CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
		"BUILD_NUMBER", "CHANGE_ID", "CHANGE_BRANCH", "CHANGE_TARGET", "GIT_BRANCH",
		"CIRCLE_BRANCH", "CIRCLE_BUILD_NUM", "CIRCLE_PULL_REQUEST",
		"CIRCLE_PROJECT_REPONAME", "CIRCLE_SHA1",
	} {
		os.Unsetenv(k)
	}
}

func TestDetect_Local(t *testing.T) {
	clearCIEnv(t)
	rc := Detect()
	if rc.Mode != core.ModeLocal {
		t.Errorf("expected local, got %s", rc.Mode)
	}
	if rc.Trigger != core.TriggerManual {
		t.Errorf("expected manual, got %s", rc.Trigger)
	}
}

func TestDetect_GenericCI(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("CI", "true")
	defer os.Unsetenv("CI")

	rc := Detect()
	if rc.Mode != core.ModeCI {
		t.Errorf("expected ci, got %s", rc.Mode)
	}
	if rc.Trigger != core.TriggerManual {
		t.Errorf("expected manual for generic CI, got %s", rc.Trigger)
	}
}

func TestDetect_GitHubPR(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("GITHUB_ACTIONS", "true")
	os.Setenv("GITHUB_EVENT_NAME", "pull_request")
	os.Setenv("GITHUB_REF", "refs/pull/42/merge")
	os.Setenv("GITHUB_BASE_REF", "main")
	os.Setenv("GITHUB_RUN_ID", "12345")
	os.Setenv("GITHUB_REPOSITORY", "org/repo")
	os.Setenv("GITHUB_ACTOR", "user")
	os.Setenv("GITHUB_SHA", "abc123")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Mode != core.ModeCI {
		t.Errorf("expected ci, got %s", rc.Mode)
	}
	if rc.Provider != "github" {
		t.Errorf("expected github, got %s", rc.Provider)
	}
	if rc.Trigger != core.TriggerPullRequest {
		t.Errorf("expected pull_request, got %s", rc.Trigger)
	}
	if rc.BaseRef != "main" {
		t.Errorf("expected base_ref=main, got %s", rc.BaseRef)
	}
	if rc.RunID != "12345" {
		t.Errorf("expected run_id=12345, got %s", rc.RunID)
	}
	if rc.Metadata["repository"] != "org/repo" {
		t.Errorf("expected repository=org/repo, got %s", rc.Metadata["repository"])
	}
}

func TestDetect_GitHubPush(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("GITHUB_ACTIONS", "true")
	os.Setenv("GITHUB_EVENT_NAME", "push")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Trigger != core.TriggerPush {
		t.Errorf("expected push, got %s", rc.Trigger)
	}
}

func TestDetect_GitHubSchedule(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("GITHUB_ACTIONS", "true")
	os.Setenv("GITHUB_EVENT_NAME", "schedule")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Trigger != core.TriggerSchedule {
		t.Errorf("expected schedule, got %s", rc.Trigger)
	}
}

func TestDetect_GitHubTag(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("GITHUB_ACTIONS", "true")
	os.Setenv("GITHUB_EVENT_NAME", "create")
	os.Setenv("GITHUB_REF_TYPE", "tag")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Trigger != core.TriggerTag {
		t.Errorf("expected tag, got %s", rc.Trigger)
	}
}

func TestDetect_GitLab_MR(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("GITLAB_CI", "true")
	os.Setenv("CI_PIPELINE_SOURCE", "merge_request_event")
	os.Setenv("CI_COMMIT_REF_NAME", "feature-branch")
	os.Setenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "main")
	os.Setenv("CI_PIPELINE_ID", "999")
	os.Setenv("CI_MERGE_REQUEST_IID", "7")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Provider != "gitlab" {
		t.Errorf("expected gitlab, got %s", rc.Provider)
	}
	if rc.Trigger != core.TriggerPullRequest {
		t.Errorf("expected pull_request, got %s", rc.Trigger)
	}
	if rc.BaseRef != "main" {
		t.Errorf("expected base_ref=main, got %s", rc.BaseRef)
	}
	if rc.Metadata["mr_iid"] != "7" {
		t.Errorf("expected mr_iid=7, got %s", rc.Metadata["mr_iid"])
	}
}

func TestDetect_Jenkins_PR(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("JENKINS_URL", "https://jenkins.example.com")
	os.Setenv("CHANGE_ID", "42")
	os.Setenv("CHANGE_BRANCH", "feature")
	os.Setenv("CHANGE_TARGET", "main")
	os.Setenv("BUILD_NUMBER", "100")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Provider != "jenkins" {
		t.Errorf("expected jenkins, got %s", rc.Provider)
	}
	if rc.Trigger != core.TriggerPullRequest {
		t.Errorf("expected pull_request, got %s", rc.Trigger)
	}
	if rc.Ref != "feature" {
		t.Errorf("expected ref=feature, got %s", rc.Ref)
	}
	if rc.BaseRef != "main" {
		t.Errorf("expected base_ref=main, got %s", rc.BaseRef)
	}
}

func TestDetect_Jenkins_Push(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("JENKINS_URL", "https://jenkins.example.com")
	os.Setenv("GIT_BRANCH", "main")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Trigger != core.TriggerPush {
		t.Errorf("expected push, got %s", rc.Trigger)
	}
}

func TestDetect_CircleCI_PR(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("CIRCLECI", "true")
	os.Setenv("CIRCLE_PULL_REQUEST", "https://github.com/org/repo/pull/5")
	os.Setenv("CIRCLE_BRANCH", "feature")
	os.Setenv("CIRCLE_BUILD_NUM", "77")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Provider != "circleci" {
		t.Errorf("expected circleci, got %s", rc.Provider)
	}
	if rc.Trigger != core.TriggerPullRequest {
		t.Errorf("expected pull_request, got %s", rc.Trigger)
	}
}

func TestDetect_CircleCI_Push(t *testing.T) {
	clearCIEnv(t)
	os.Setenv("CIRCLECI", "true")
	os.Setenv("CIRCLE_BRANCH", "main")
	defer func() { clearCIEnv(t) }()

	rc := Detect()
	if rc.Trigger != core.TriggerPush {
		t.Errorf("expected push, got %s", rc.Trigger)
	}
}
