package gitlab

import "strings"

// pushOptions are the push options GitLab takes (lib/gitlab/push_options.rb).
// Each maps to the name a policy uses: its own, or, for the two that are a second
// name of another option, that option's.
var pushOptions = map[string]string{
	"ci.input":                  "ci.input",
	"ci.no_pipeline":            "ci.no_pipeline",
	"ci.skip":                   "ci.skip",
	"ci.variable":               "ci.variable",
	"integrations.skip_ci":      "integrations.skip_ci",
	"merge_request.assign":      "merge_request.assign",
	"merge_request.auto_merge":  "merge_request.auto_merge",
	"merge_request.create":      "merge_request.create",
	"merge_request.description": "merge_request.description",
	"merge_request.draft":       "merge_request.draft",
	"merge_request.label":       "merge_request.label",
	"merge_request.merge_when_pipeline_succeeds": "merge_request.auto_merge",
	"merge_request.milestone":                    "merge_request.milestone",
	"merge_request.remove_source_branch":         "merge_request.remove_source_branch",
	"merge_request.squash":                       "merge_request.squash",
	"merge_request.target":                       "merge_request.target",
	"merge_request.target_project":               "merge_request.target_project",
	"merge_request.title":                        "merge_request.title",
	"merge_request.unassign":                     "merge_request.unassign",
	"merge_request.unlabel":                      "merge_request.unlabel",
	"secret_detection.skip_all":                  "secret_push_protection.skip_all",
	"secret_push_protection.skip_all":            "secret_push_protection.skip_all",
	"security_policy.bypass_reason":              "security_policy.bypass_reason",
}

// canonicalPushOption reads a push option as GitLab does, <namespace>.<key> with
// an optional =<value>, where the namespace "mr" is "merge_request". ok is false
// for an option GitLab ignores, or one it learned after this list was written:
// policy then refuses it, since it may be another name of an option a rule
// denies.
func canonicalPushOption(option string) (name, value string, ok bool) {
	name, value, _ = strings.Cut(option, "=")
	if key, alias := strings.CutPrefix(name, "mr."); alias {
		name = "merge_request." + key
	}
	name, ok = pushOptions[name]
	return name, value, ok
}
