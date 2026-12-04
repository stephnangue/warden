package api

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// Skill is an agent skill as the server returns it. Skills are one global set:
// any namespace reads them, and only the root namespace writes them. A list
// leaves Body empty; read the skill for it.
type Skill struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	Requires    []string `json:"requires,omitempty"`
	Upstream    string   `json:"upstream,omitempty"`
	Provider    string   `json:"provider,omitempty"`
	Body        string   `json:"body,omitempty"`
	// Origin is "seed" for a skill the server seeded and "user" for one an
	// operator created. Version increases with each write.
	Origin    string    `json:"origin"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Warnings  []string  `json:"warnings,omitempty"`
}

// SkillInput is the body of a skill create or update. On update a nil field
// keeps the stored value and a non-nil one replaces it, even when empty: an
// empty Upstream or Provider clears it, an empty non-nil Requires clears the
// dependencies, and an empty Description, Category or Body is refused. On
// create a nil field is empty.
type SkillInput struct {
	Description *string
	Category    *string
	Requires    []string
	Upstream    *string
	Provider    *string
	Body        *string
}

// body renders in as the request body, sending only the fields it sets.
func (in *SkillInput) body() map[string]any {
	out := map[string]any{}
	if in == nil {
		return out
	}
	if in.Description != nil {
		out["description"] = *in.Description
	}
	if in.Category != nil {
		out["category"] = *in.Category
	}
	if in.Requires != nil {
		out["requires"] = in.Requires
	}
	if in.Upstream != nil {
		out["upstream"] = *in.Upstream
	}
	if in.Provider != nil {
		out["provider"] = *in.Provider
	}
	if in.Body != nil {
		out["body"] = *in.Body
	}
	return out
}

func (c *Sys) skillRequest(ctx context.Context, r *Request) (*Skill, error) {
	var s Skill
	if err := c.dataRequest(ctx, r, &s, "skill"); err != nil {
		return nil, err
	}
	return &s, nil
}

// CreateSkill creates the skill name.
func (c *Sys) CreateSkill(name string, input *SkillInput) (*Skill, error) {
	return c.CreateSkillWithContext(context.Background(), name, input)
}

// CreateSkillWithContext creates the skill name with context.
func (c *Sys) CreateSkillWithContext(ctx context.Context, name string, input *SkillInput) (*Skill, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/skills/%s", name))
	if err := r.SetJSONBody(input.body()); err != nil {
		return nil, err
	}
	return c.skillRequest(ctx, r)
}

// ReadSkill reads the skill name, its body included.
func (c *Sys) ReadSkill(name string) (*Skill, error) {
	return c.ReadSkillWithContext(context.Background(), name)
}

// ReadSkillWithContext reads the skill name with context.
func (c *Sys) ReadSkillWithContext(ctx context.Context, name string) (*Skill, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/skills/%s", name))
	return c.skillRequest(ctx, r)
}

// UpdateSkill updates the skill name with the fields input sets.
func (c *Sys) UpdateSkill(name string, input *SkillInput) (*Skill, error) {
	return c.UpdateSkillWithContext(context.Background(), name, input)
}

// UpdateSkillWithContext updates the skill name with context.
func (c *Sys) UpdateSkillWithContext(ctx context.Context, name string, input *SkillInput) (*Skill, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPut, fmt.Sprintf("/v1/sys/skills/%s", name))
	if err := r.SetJSONBody(input.body()); err != nil {
		return nil, err
	}
	return c.skillRequest(ctx, r)
}

// DeleteSkill deletes the skill name and returns the server's warnings.
func (c *Sys) DeleteSkill(name string) ([]string, error) {
	return c.DeleteSkillWithContext(context.Background(), name)
}

// DeleteSkillWithContext deletes the skill name with context.
func (c *Sys) DeleteSkillWithContext(ctx context.Context, name string) ([]string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/sys/skills/%s", name))
	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil || resource == nil {
		// The skill is deleted; a body that does not parse only loses warnings.
		return nil, nil
	}
	return resource.Warnings, nil
}

// ListSkills lists every skill, each without its body.
func (c *Sys) ListSkills() ([]*Skill, error) {
	return c.ListSkillsWithContext(context.Background())
}

// ListSkillsWithContext lists the skills with context.
func (c *Sys) ListSkillsWithContext(ctx context.Context) ([]*Skill, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/skills")
	r.Params.Set("warden-list", "true")

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return []*Skill{}, nil
	}
	items, _ := resource.Data["skills"].([]any)
	skills := make([]*Skill, 0, len(items))
	for _, item := range items {
		var s Skill
		if err := decodeData(item, &s, "skill"); err != nil {
			return nil, err
		}
		skills = append(skills, &s)
	}
	return skills, nil
}
