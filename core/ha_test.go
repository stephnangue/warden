package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authhelper "github.com/stephnangue/warden/auth/helper"
	jwtmethod "github.com/stephnangue/warden/auth/method/jwt"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/logical"
)

func TestHA_SingleNode(t *testing.T) {
	physBackend, haBackend := newInmemHABackends(t)
	require.True(t, haBackend.HAEnabled())

	// Create core with HA enabled
	c := createHACore(t, physBackend, haBackend, "http://127.0.0.1:8400")
	defer c.Shutdown()

	// Core starts sealed and standby
	assert.True(t, c.Sealed())
	assert.True(t, c.Standby())

	// Initialize and unseal
	initAndUnsealCore(t, c)

	// Wait for the node to become active
	active := waitForActiveNode(t, []*Core{c}, 5*time.Second)
	require.NotNil(t, active)

	// Verify state
	assert.False(t, c.Sealed())
	assert.False(t, c.Standby())
	assert.False(t, c.ActiveTime().IsZero())

	// Verify leader info
	isLeader, leaderAddr, _, err := c.Leader()
	require.NoError(t, err)
	assert.True(t, isLeader)
	assert.Equal(t, "http://127.0.0.1:8400", leaderAddr)
}

func TestHA_LeaderEndpoint(t *testing.T) {
	// Create a non-HA core
	c := createTestCore(t)

	// Leader should return ErrHANotEnabled for non-HA cores
	_, _, _, err := c.Leader()
	assert.ErrorIs(t, err, ErrHANotEnabled)

	// HAEnabled should return false
	assert.False(t, c.HAEnabled())
}

func TestHA_StepDown_NoHA(t *testing.T) {
	c := createTestCore(t)

	err := c.StepDown()
	assert.ErrorIs(t, err, ErrHANotEnabled)
}

func TestHA_Standby_Method(t *testing.T) {
	c := createTestCore(t)

	// createTestCore sets standby to false (active)
	assert.False(t, c.Standby())
}

func TestHA_Sealed_Node(t *testing.T) {
	physBackend, haBackend := newInmemHABackends(t)

	// Create HA core but don't initialize or unseal
	c := createHACore(t, physBackend, haBackend, "http://127.0.0.1:8400")
	defer c.Shutdown()

	// Sealed node should report sealed and standby
	assert.True(t, c.Sealed())
	assert.True(t, c.Standby())
	assert.True(t, c.HAEnabled())

	// Leader should return ErrSealed for sealed HA nodes
	_, _, _, err := c.Leader()
	assert.ErrorIs(t, err, consts.ErrSealed)
}

func TestHA_StepDown_Sealed(t *testing.T) {
	physBackend, haBackend := newInmemHABackends(t)

	c := createHACore(t, physBackend, haBackend, "http://127.0.0.1:8400")
	defer c.Shutdown()

	// StepDown on a sealed node should return ErrSealed
	err := c.StepDown()
	assert.ErrorIs(t, err, consts.ErrSealed)
}

func TestHA_Leader_Standby_Info(t *testing.T) {
	active, standby, core1, core2, _ := setupTwoNodeHA(t)
	defer core1.Shutdown()
	defer core2.Shutdown()

	// Active should report itself as leader with its own address
	isLeader, leaderAddr, _, err := active.Leader()
	require.NoError(t, err)
	assert.True(t, isLeader)
	assert.Equal(t, active.redirectAddr, leaderAddr)

	// Standby should report not-leader but know the active's address
	isLeader, leaderAddr, _, err = standby.Leader()
	require.NoError(t, err)
	assert.False(t, isLeader)
	assert.Equal(t, active.redirectAddr, leaderAddr)

	// Shutdown active to trigger failover
	err = active.Shutdown()
	require.NoError(t, err)

	// Determine remaining core
	remaining := core1
	if active == core1 {
		remaining = core2
	}

	// Wait for promotion
	newActive := waitForActiveNode(t, []*Core{remaining}, 10*time.Second)
	require.NotNil(t, newActive)

	// New active should now report itself as leader
	isLeader, leaderAddr, _, err = newActive.Leader()
	require.NoError(t, err)
	assert.True(t, isLeader)
	assert.Equal(t, newActive.redirectAddr, leaderAddr)
}

func TestHA_Health_StatusCodes(t *testing.T) {
	physBackend, haBackend := newInmemHABackends(t)

	c := createHACore(t, physBackend, haBackend, "http://127.0.0.1:8400")
	defer c.Shutdown()

	// Before init: sealed=true, standby=true
	assert.True(t, c.Sealed(), "should be sealed before init")
	assert.True(t, c.Standby(), "should be standby before init")

	initialized, err := c.Initialized(context.Background())
	require.NoError(t, err)
	assert.False(t, initialized, "should not be initialized")

	// Initialize and unseal
	initAndUnsealCore(t, c)

	// Wait for active
	waitForActiveNode(t, []*Core{c}, 5*time.Second)

	// Active: sealed=false, standby=false
	assert.False(t, c.Sealed(), "should not be sealed when active")
	assert.False(t, c.Standby(), "should not be standby when active")

	initialized, err = c.Initialized(context.Background())
	require.NoError(t, err)
	assert.True(t, initialized, "should be initialized")
}

// The node that becomes active applies its own bootstrap block, and a standby
// writes nothing. After a failover the new leader applies its own file: here
// another description for the group, which the group then carries.
func TestHA_BootstrapAppliesOnActivation(t *testing.T) {
	origSleep := manualStepDownSleepPeriod
	manualStepDownSleepPeriod = 100 * time.Millisecond
	defer func() { manualStepDownSleepPeriod = origSleep }()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	withBlock := func(description string) func(*CoreConfig) {
		return func(conf *CoreConfig) {
			conf.AuthMethods = map[string]logical.Factory{"jwt": jwtmethod.Factory}
			conf.AuthMethodDescriptions = map[string]authhelper.Description{"jwt": jwtmethod.Description()}
			conf.Bootstrap = &config.BootstrapBlock{
				Auths: []*config.BootstrapAuth{{Type: "jwt", Path: "ci",
					Config: map[string]any{"jwt_validation_pubkeys": []any{pubPEM}, "bound_audiences": "warden"}}},
				Groups: []*config.BootstrapGroup{{Name: "deployers", Description: description, Roles: []string{"warden-admin"},
					Rules: []map[string][]string{{"mount": {"auth/ci/"}, "sub": {"deployer"}}}}},
			}
		}
	}
	physBackend, haBackend := newInmemHABackends(t)
	core1 := createHACoreWith(t, physBackend, haBackend, "http://node1:8400", withBlock("node1"))
	core2 := createHACoreWith(t, physBackend, haBackend, "http://node2:8400", withBlock("node2"))
	defer core1.Shutdown()
	defer core2.Shutdown()
	_, unsealKey := initAndUnsealCore(t, core1)
	unsealCore(t, core2, unsealKey)
	active := waitForActiveNode(t, []*Core{core1, core2}, 5*time.Second)
	standby := waitForStandbyNode(t, []*Core{core1, core2}, 5*time.Second)

	description := func(c *Core) string {
		g, _, err := c.identityStore.GetGroup(rootCtx(), "deployers")
		if err != nil {
			return ""
		}
		return g.Description
	}
	want := map[*Core]string{core1: "node1", core2: "node2"}
	// A run stores its report at its end, after it has written the group.
	require.Eventually(t, func() bool { return active.bootstrap.last.Load() != nil }, 10*time.Second, 20*time.Millisecond)
	assert.Equal(t, want[active], description(active))
	report := active.bootstrap.last.Load()
	for _, o := range report.Objects {
		assert.Equal(t, bootstrapApplied, o.Status, "%s %s: %s", o.Kind, o.Name, o.Error)
	}
	assert.Nil(t, standby.bootstrap.last.Load(), "a standby never runs")

	require.NoError(t, active.StepDown())
	newActive := waitForActiveNode(t, []*Core{standby}, 10*time.Second)
	require.Eventually(t, func() bool { return description(newActive) == want[newActive] }, 10*time.Second, 20*time.Millisecond,
		"the new leader applies its own file")
}
