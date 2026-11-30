package logical

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testGroup() *Group {
	return &Group{
		ID:          "id-1",
		Name:        "deployers",
		Type:        GroupTypeVirtual,
		Description: "CI deployers",
		Roles:       []string{"deploy", "read"},
		Rules: []GroupRule{
			{"mount": {"auth/jwt/"}, "repo": {"acme/*"}},
			{"mount": {"auth/k8s/"}, "workload": {"a", "b"}},
		},
		ValidUntil: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		Metadata:   map[string]string{"owner": "platform"},
	}
}

func TestParseGroupType(t *testing.T) {
	for _, s := range []string{"virtual", "static", "directory"} {
		gt, err := ParseGroupType(s)
		require.NoError(t, err)
		assert.Equal(t, GroupType(s), gt)
	}
	for _, s := range []string{"", "selector", "Virtual", "external"} {
		_, err := ParseGroupType(s)
		assert.Error(t, err, s)
	}
}

func TestGroup_CloneIsDeep(t *testing.T) {
	g := testGroup()
	c := g.Clone()
	require.Equal(t, g, c)

	c.Roles[0] = "x"
	c.Rules[0]["repo"][0] = "x"
	c.Rules[1]["new"] = []string{"y"}
	c.Metadata["owner"] = "x"
	assert.Equal(t, "deploy", g.Roles[0])
	assert.Equal(t, "acme/*", g.Rules[0]["repo"][0])
	assert.NotContains(t, g.Rules[1], "new")
	assert.Equal(t, "platform", g.Metadata["owner"])

	assert.Equal(t, len(c.Roles), cap(c.Roles), "no spare capacity")
	assert.Equal(t, len(c.Rules[1]["workload"]), cap(c.Rules[1]["workload"]))
	assert.Nil(t, (*Group)(nil).Clone())

	g.Declarative, g.Declared = true, &DeclaredMark{Hash: "h", Salt: []byte{1}}
	c = g.Clone()
	require.Equal(t, g, c)
	c.Declared.Hash, c.Declared.Salt[0] = "x", 2
	assert.Equal(t, &DeclaredMark{Hash: "h", Salt: []byte{1}}, g.Declared, "the mark is copied, not shared")
}

func TestGroup_Hash(t *testing.T) {
	base := testGroup().Hash()

	same := testGroup()
	same.ID, same.CreatedAt, same.UpdatedAt = "other-id", time.Now(), time.Now()
	assert.Equal(t, base, same.Hash(), "ID and timestamps are not content")

	marked := testGroup()
	marked.Declarative, marked.Declared = true, &DeclaredMark{Hash: "h", ReleasedAt: time.Now()}
	assert.Equal(t, base, marked.Hash(), "marking a group is not a change to it")

	zoned := testGroup()
	zoned.ValidUntil = zoned.ValidUntil.In(time.FixedZone("UTC+2", 2*60*60))
	assert.Equal(t, base, zoned.Hash(), "valid_until hashes as an instant, whatever its zone")

	for name, mutate := range map[string]func(*Group){
		"name":        func(g *Group) { g.Name = "x" },
		"type":        func(g *Group) { g.Type = GroupTypeStatic },
		"description": func(g *Group) { g.Description = "x" },
		"roles":       func(g *Group) { g.Roles = []string{"deploy"} },
		"selector":    func(g *Group) { g.Rules[0]["repo"] = []string{"acme/x"} },
		"rule order":  func(g *Group) { g.Rules[0], g.Rules[1] = g.Rules[1], g.Rules[0] },
		"valid_until": func(g *Group) { g.ValidUntil = g.ValidUntil.Add(time.Nanosecond) },
		"no end":      func(g *Group) { g.ValidUntil = time.Time{} },
		"metadata":    func(g *Group) { g.Metadata["owner"] = "x" },
		"split value": func(g *Group) { g.Rules[1]["workload"] = []string{"ab"} },
	} {
		g := testGroup()
		mutate(g)
		assert.NotEqual(t, base, g.Hash(), name)
	}
	assert.Equal(t, "group:deployers", GroupLabel("deployers"))
}

func TestGroup_SelectorCount(t *testing.T) {
	assert.Equal(t, 4, testGroup().SelectorCount(), "every key of every rule, mount included")
	assert.Zero(t, (&Group{}).SelectorCount())
}

func TestAdmission_Membership(t *testing.T) {
	var nilAdm *Admission
	assert.Nil(t, nilAdm.LoadMembership())
	assert.False(t, nilAdm.CompareAndSwapMembership(nil, &Membership{}))

	adm := &Admission{}
	assert.Nil(t, adm.LoadMembership())
	m1 := &Membership{Gen: 1}
	assert.True(t, adm.CompareAndSwapMembership(nil, m1))
	assert.Same(t, m1, adm.LoadMembership())
	assert.False(t, adm.CompareAndSwapMembership(nil, &Membership{Gen: 2}), "a stale old value loses")
	assert.Same(t, m1, adm.LoadMembership())
	assert.Zero(t, testing.AllocsPerRun(100, func() { _ = adm.LoadMembership() }))
}
