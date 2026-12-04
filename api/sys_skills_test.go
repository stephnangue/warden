package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const deploySkillJSON = `{"data":{
	"name":"deploy-runbook",
	"description":"Deploy with the runbook",
	"category":"custom",
	"requires":["troubleshooting"],
	"upstream":"github",
	"body":"# Deploy",
	"origin":"user",
	"version":2,
	"created_at":"2026-12-01T10:00:00Z",
	"updated_at":"2026-12-02T10:00:00Z"
},"warnings":["w1"]}`

func TestSys_CreateSkill(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusCreated, deploySkillJSON)

	skill, err := client.Sys().CreateSkill("deploy-runbook", &SkillInput{
		Description: strPtr("Deploy with the runbook"),
		Category:    strPtr("custom"),
		Requires:    []string{"troubleshooting"},
		Upstream:    strPtr("github"),
		Body:        strPtr("# Deploy"),
	})
	require.NoError(t, err)

	assert.Equal(t, http.MethodPost, rec.method)
	assert.Equal(t, "/v1/sys/skills/deploy-runbook", rec.path)
	assert.Equal(t, map[string]any{
		"description": "Deploy with the runbook",
		"category":    "custom",
		"requires":    []any{"troubleshooting"},
		"upstream":    "github",
		"body":        "# Deploy",
	}, rec.body, "a nil field is not sent")

	assert.Equal(t, &Skill{
		Name:        "deploy-runbook",
		Description: "Deploy with the runbook",
		Category:    "custom",
		Requires:    []string{"troubleshooting"},
		Upstream:    "github",
		Body:        "# Deploy",
		Origin:      "user",
		Version:     2,
		CreatedAt:   time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		UpdatedAt:   time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
		Warnings:    []string{"w1"},
	}, skill)
}

// An update sends only the fields it sets; one set empty is sent empty, so the
// server clears it.
func TestSys_UpdateSkill_SendsOnlySetFields(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input *SkillInput
		want  map[string]any
	}{
		{"nil input", nil, map[string]any{}},
		{"nothing set", &SkillInput{}, map[string]any{}},
		{"cleared", &SkillInput{Upstream: strPtr(""), Provider: strPtr(""), Requires: []string{}},
			map[string]any{"upstream": "", "provider": "", "requires": []any{}}},
		{"set", &SkillInput{Description: strPtr("new")}, map[string]any{"description": "new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, rec := newRoleServer(t, http.StatusOK, deploySkillJSON)
			_, err := client.Sys().UpdateSkill("deploy-runbook", tc.input)
			require.NoError(t, err)
			assert.Equal(t, http.MethodPut, rec.method)
			assert.Equal(t, "/v1/sys/skills/deploy-runbook", rec.path)
			assert.Equal(t, tc.want, rec.body)
		})
	}
}

func TestSys_ReadSkill(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, deploySkillJSON)
	skill, err := client.Sys().ReadSkill("deploy-runbook")
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/sys/skills/deploy-runbook", rec.path)
	assert.Equal(t, "# Deploy", skill.Body)

	client, _ = newRoleServer(t, http.StatusNotFound, `{"errors":["skill \"ghost\" not found"]}`)
	_, err = client.Sys().ReadSkill("ghost")
	var respErr *ResponseError
	require.ErrorAs(t, err, &respErr)
	assert.Equal(t, http.StatusNotFound, respErr.StatusCode)
}

// A list reads data.skills, each skill without its body.
func TestSys_ListSkills(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{"skills":[
		{"name":"aws","description":"AWS","category":"provider-guide","provider":"aws","origin":"seed","version":1},
		{"name":"troubleshooting","description":"When a call fails","category":"troubleshooting","origin":"seed","version":3}
	]}}`)

	skills, err := client.Sys().ListSkills()
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/sys/skills", rec.path)
	assert.Equal(t, "true", rec.query.Get("warden-list"))

	require.Len(t, skills, 2)
	assert.Equal(t, "aws", skills[0].Name)
	assert.Equal(t, "aws", skills[0].Provider)
	assert.Equal(t, "seed", skills[0].Origin)
	assert.Equal(t, 3, skills[1].Version)
	assert.Empty(t, skills[1].Body)

	client, _ = newRoleServer(t, http.StatusOK, `{"data":{"skills":[]}}`)
	skills, err = client.Sys().ListSkills()
	require.NoError(t, err)
	assert.Empty(t, skills)
}

func TestSys_DeleteSkill(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{"message":"Successfully deleted skill deploy-runbook"},"warnings":["w1"]}`)
	warnings, err := client.Sys().DeleteSkill("deploy-runbook")
	require.NoError(t, err)
	assert.Equal(t, http.MethodDelete, rec.method)
	assert.Equal(t, "/v1/sys/skills/deploy-runbook", rec.path)
	assert.Equal(t, []string{"w1"}, warnings)

	client, _ = newRoleServer(t, http.StatusNoContent, "")
	warnings, err = client.Sys().DeleteSkill("deploy-runbook")
	require.NoError(t, err)
	assert.Nil(t, warnings)
}
