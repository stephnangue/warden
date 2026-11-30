package core

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-uuid"
	"github.com/openbao/openbao/sdk/v2/helper/shamir"
	"github.com/stephnangue/warden/core/seal"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/internal/pgpkeys"
	"github.com/stephnangue/warden/logger"
)

// InitParams keeps the init function from being littered with too many
// params, that's it!
type InitParams struct {
	BarrierConfig   *SealConfig
	RecoveryConfig  *SealConfig
	RootTokenPGPKey string

	// SkipRootToken initializes with no root token: none is minted, so none
	// is returned, printed, stored or revoked. A server whose config holds a
	// bootstrap block initializes itself so: operator access comes from the
	// block.
	SkipRootToken bool
}

// InitResult is used to provide the key parts back after
// they are generated as part of the initialization.
type InitResult struct {
	SecretShares   [][]byte
	RecoveryShares [][]byte
	RootToken      string
}

var initInProgress uint32

// Initialized checks if the Warden is already initialized. This means that
// the barrier has been created (with keyring and root key)
// and the seal config written to storage,
func (c *Core) Initialized(ctx context.Context) (bool, error) {
	// Check the barrier first
	init, err := c.InitializedLocally(ctx)
	if err != nil || init {
		return init, err
	}

	return false, nil
}

// InitializedLocally checks if Warden is already initialized from the
// local node's perspective. This is the same thing as Initialized, unless
// using Raft, in which case Initialized may return true (because a peer
// we're joining to has been initialized) while InitializedLocally returns
// false (because we're not done bootstrapping raft on the local node).
func (c *Core) InitializedLocally(ctx context.Context) (bool, error) {
	// Check the barrier first
	init, err := c.barrier.Initialized(ctx)
	if err != nil {
		c.logger.Error("barrier init check failed",
			logger.Err(err),
		)
		return false, err
	}
	if !init {
		c.logger.Info("security barrier not initialized")
		return false, nil
	}

	// Verify the seal configuration
	sealConf, err := c.seal.BarrierConfig(ctx)
	if err != nil {
		return false, err
	}
	if sealConf == nil {
		return false, errBarrierWithoutSealConfig
	}

	return true, nil
}

// errBarrierWithoutSealConfig is a keyring with no seal config: an init
// between its first two writes, or one that stopped there.
var errBarrierWithoutSealConfig = errors.New("core: barrier reports initialized but no seal configuration found")

// Initialize is used to initialize Warden with the given
// configurations.
func (c *Core) Initialize(ctx context.Context, initParams *InitParams) (*InitResult, error) {
	results, err := c.initializeInternal(ctx, initParams)
	if err != nil {
		return results, err
	}
	if c.seal.RecoveryKeySupported() {
		recoveryConfig, err := c.seal.RecoveryConfig(ctx)
		if err != nil {
			// Discard the error; we know we initialized successfully.
			c.logger.Error("failed to read recovery configuration", logger.Err(err))
			return results, nil
		}

		if recoveryConfig.SecretShares == 0 {
			// When we have no recovery keys generated on an auto-unseal
			// mechanism, the caller has no option but to restart the service.
			// This ensures we can start using the node immediately.
			if err := c.UnsealWithStoredKeys(ctx); err != nil {
				// Discard this error; caller will need the root key to debug.
				c.logger.Error("failed to automatically unseal after initialization with no recovery keys", logger.Err(err))
				return results, nil
			}
		}
	}

	return results, nil
}

func (c *Core) initializeInternal(ctx context.Context, initParams *InitParams) (*InitResult, error) {
	atomic.StoreUint32(&initInProgress, 1)
	defer atomic.StoreUint32(&initInProgress, 0)
	barrierConfig := initParams.BarrierConfig
	recoveryConfig := initParams.RecoveryConfig

	// N.B. Although the core is capable of handling situations where some keys
	// are stored and some aren't, in practice, multiple auto-unseal seals make this
	// extremely hard to reason about. The reason is that each seal needs to encode the root key
	// separately, which means the shares must be generated independently,
	// which means both that the shares will be different *AND* there would
	// need to be a way to actually allow fetching of the generated keys by
	// operators.
	if c.SealAccess().StoredKeysSupported() == seal.StoredKeysSupportedGeneric {
		if len(barrierConfig.PGPKeys) > 0 {
			return nil, errors.New("PGP keys not supported when storing shares")
		}
		barrierConfig.SecretShares = 1
		barrierConfig.SecretThreshold = 1
		if barrierConfig.StoredShares != 1 {
			c.logger.Warn("stored keys supported on init, forcing shares/threshold to 1")
		}
	}

	barrierConfig.StoredShares = 1

	// Check if the seal configuration is valid
	if err := barrierConfig.Validate(); err != nil {
		c.logger.Error("invalid seal configuration",
			logger.Err(err),
		)
		return nil, fmt.Errorf("invalid seal configuration: %w", err)
	}

	if c.seal.RecoveryKeySupported() {
		if recoveryConfig == nil {
			return nil, errors.New("recovery configuration must be supplied")
		}

		// Check if the seal configuration is valid
		if err := recoveryConfig.ValidateRecovery(); err != nil {
			c.logger.Error("invalid recovery configuration",
				logger.Err(err),
			)
			return nil, fmt.Errorf("invalid recovery configuration: %w", err)
		}
	}

	// Avoid an initialization race on the local node.
	c.stateLock.Lock()
	defer c.stateLock.Unlock()

	// Check if we are initialized
	init, err := c.Initialized(ctx)
	if err != nil {
		return nil, err
	}
	if init {
		return nil, ErrAlreadyInit
	}

	// If we have a HA backend, acquire an initialization lock. This type of
	// race condition is possible on some storage backends which allow
	// multiple writers, such as PostgreSQL, with declarative initialization
	// if multiple nodes come up at the same exact time.
	if c.ha != nil {
		// Create a lock
		uuid, err := uuid.GenerateUUID()
		if err != nil {
			return nil, fmt.Errorf("failed to generate uuid: %w", err)
		}
		lock, err := c.ha.LockWith(CoreInitLockPath, uuid)
		if err != nil {
			return nil, fmt.Errorf("failed to create initialization lock: %w", err)
		}

		stopCh := make(chan struct{})
		go func() {
			// Add a timeout for lock acquisition: if multiple nodes race to
			// acquire this lock, we wish to stop the losing nodes rather than
			// hang indefinitely. One initialization is sufficient in this
			// case.
			time.Sleep(5 * time.Second)
			stopCh <- struct{}{}
		}()

		// This lock should not be held long enough to trigger a loss of
		// leadership so ignore the loss channel.
		_, err = lock.Lock(stopCh)
		if err != nil {
			c.logger.Error("got error acquiring lock",
				logger.Err(err),
			)
			return nil, ErrParallelInit
		}

		// Check if we are initialized again after acquiring this lock.
		init, err = c.InitializedLocally(ctx)
		if err != nil {
			return nil, err
		}
		if init {
			return nil, ErrAlreadyInit
		}

		c.logger.Info("acquired HA initialization lock")

		defer func() {
			if err := lock.Unlock(); err != nil {
				c.logger.Error("failed to unlock initialization lock",
					logger.Err(err),
				)
			}
		}()
	}

	err = c.seal.Init(ctx)
	if err != nil {
		c.logger.Error("failed to initialize seal",
			logger.Err(err),
		)
		return nil, fmt.Errorf("error initializing seal: %w", err)
	}

	// Ask the seal before the first write. The keyring and the seal config
	// are written before the seal encrypts the stored key, so a seal that
	// failed only then would leave a keyring nobody can open; one that fails
	// here leaves storage uninitialized, and the next attempt starts over.
	if as, ok := c.seal.(*autoSeal); ok {
		if _, err := as.Encrypt(ctx, []byte("a"), nil); err != nil {
			c.logger.Error("the seal can't encrypt; nothing was written", logger.Err(err))
			return nil, fmt.Errorf("the seal can't encrypt, so nothing was written: %w", err)
		}
	}

	barrierKey, barrierKeyShares, err := c.generateShares(barrierConfig)
	if err != nil {
		c.logger.Error("error generating shares",
			logger.Err(err),
		)
		return nil, err
	}

	var sealKey []byte
	var sealKeyShares [][]byte

	if barrierConfig.StoredShares == 1 && c.seal.BarrierType() == seal.WrapperTypeShamir {
		sealKey, sealKeyShares, err = c.generateShares(barrierConfig)
		if err != nil {
			c.logger.Error("error generating shares",
				logger.Err(err),
			)
			return nil, err
		}
	}

	// Initialize the barrier
	if err := c.barrier.Initialize(ctx, barrierKey, sealKey, c.secureRandomReader); err != nil {
		c.logger.Error("failed to initialize barrier",
			logger.Err(err),
		)
		return nil, fmt.Errorf("failed to initialize barrier: %w", err)
	}
	c.logger.Info("security barrier initialized",
		logger.Any("stored", barrierConfig.StoredShares),
		logger.Any("shares", barrierConfig.SecretShares),
		logger.Any("threshold", barrierConfig.SecretThreshold),
	)

	// Unseal the barrier
	if err := c.barrier.Unseal(ctx, barrierKey); err != nil {
		c.logger.Error("failed to unseal barrier",
			logger.Err(err),
		)
		return nil, fmt.Errorf("failed to unseal barrier: %w", err)
	}

	// Ensure the barrier is re-sealed
	defer func() {
		// Defers are LIFO so we need to run this here too to ensure the stop
		// happens before sealing. preSeal also stops, so we just make the
		// stopping safe against multiple calls.
		if err := c.barrier.Seal(); err != nil {
			c.logger.Error("failed to seal barrier",
				logger.Err(err),
			)
		}
	}()

	err = c.seal.SetBarrierConfig(ctx, barrierConfig)
	if err != nil {
		c.logger.Error("failed to save barrier configuration",
			logger.Err(err),
		)
		return nil, fmt.Errorf("barrier configuration saving failed: %w", err)
	}

	results := &InitResult{
		SecretShares: [][]byte{},
	}

	// If we are storing shares, pop them out of the returned results and push
	// them through the seal
	switch c.seal.StoredKeysSupported() {
	case seal.StoredKeysSupportedShamirRoot:
		keysToStore := [][]byte{barrierKey}
		shamirWrapper, err := c.seal.GetShamirWrapper()
		if err != nil {
			return nil, err
		}
		if err := shamirWrapper.SetAesGcmKeyBytes(sealKey); err != nil {
			c.logger.Error("failed to set seal key",
				logger.Err(err),
			)
			return nil, fmt.Errorf("failed to set seal key: %w", err)
		}
		if err := c.seal.SetStoredKeys(ctx, keysToStore); err != nil {
			c.logger.Error("failed to store keys",
				logger.Err(err),
			)
			return nil, fmt.Errorf("failed to store keys: %w", err)
		}
		results.SecretShares = sealKeyShares
	case seal.StoredKeysSupportedGeneric:
		keysToStore := [][]byte{barrierKey}
		if err := c.seal.SetStoredKeys(ctx, keysToStore); err != nil {
			c.logger.Error("failed to store keys",
				logger.Err(err),
			)
			return nil, fmt.Errorf("failed to store keys: %w", err)
		}
	default:
		// We don't support initializing an old-style Shamir seal anymore, so
		// this case is only reachable by tests.
		results.SecretShares = barrierKeyShares
	}

	// Generate initial cluster TLS identity if HA is enabled.
	if err := c.setupCluster(ctx); err != nil {
		c.logger.Error("cluster setup failed during init", logger.Err(err))
		return nil, err
	}

	activeCtx, ctxCancel := context.WithCancel(namespace.RootContext(nil))
	if err := c.postUnseal(activeCtx, ctxCancel, standardUnsealStrategy{}); err != nil {
		c.logger.Error("post-unseal setup failed during init",
			logger.Err(err),
		)
		return nil, err
	}

	// Save the configuration regardless, but only generate a key if it's not
	// disabled. When using recovery keys they are stored in the barrier, so
	// this must happen post-unseal.
	if c.seal.RecoveryKeySupported() {
		err = c.seal.SetRecoveryConfig(ctx, recoveryConfig)
		if err != nil {
			c.logger.Error("failed to save recovery configuration",
				logger.Err(err),
			)
			return nil, fmt.Errorf("recovery configuration saving failed: %w", err)
		}

		if recoveryConfig.SecretShares > 0 {
			recoveryKey, recoveryUnsealKeys, err := c.generateShares(recoveryConfig)
			if err != nil {
				c.logger.Error("failed to generate recovery shares",
					logger.Err(err),
				)
				return nil, err
			}

			err = c.seal.SetRecoveryKey(ctx, recoveryKey)
			if err != nil {
				return nil, err
			}

			results.RecoveryShares = recoveryUnsealKeys
		}
	}

	// Generate a new root token, unless asked for none.
	if initParams.SkipRootToken {
		c.logger.Info("initialized with no root token")
	} else {
		rootToken, err := c.tokenStore.GenerateRootToken()
		if err != nil {
			c.logger.Error("root token generation failed",
				logger.Err(err),
			)
			return nil, err
		}
		results.RootToken = rootToken
		c.logger.Info("root token generated")
	}

	if initParams.RootTokenPGPKey != "" && results.RootToken != "" {
		_, encryptedVals, err := pgpkeys.EncryptShares([][]byte{[]byte(results.RootToken)}, []string{initParams.RootTokenPGPKey})
		if err != nil {
			c.logger.Error("root token encryption failed",
				logger.Err(err),
			)
			return nil, err
		}
		results.RootToken = base64.StdEncoding.EncodeToString(encryptedVals[0])
	}

	// Prepare to re-seal
	if err := c.preSeal(); err != nil {
		c.logger.Error("pre-seal teardown failed",
			logger.Err(err),
		)
		return nil, err
	}

	return results, nil
}

func (c *Core) generateShares(sc *SealConfig) ([]byte, [][]byte, error) {
	// Generate a root key
	rootKey, err := c.barrier.GenerateKey(c.secureRandomReader)
	if err != nil {
		return nil, nil, fmt.Errorf("key generation failed: %w", err)
	}

	// Return the root key if only a single key part is used
	var unsealKeys [][]byte
	if sc.SecretShares == 1 {
		unsealKeys = append(unsealKeys, rootKey)
	} else {
		// Split the root key using the Shamir algorithm
		shares, err := shamir.Split(rootKey, sc.SecretShares, sc.SecretThreshold)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate barrier shares: %w", err)
		}
		unsealKeys = shares
	}

	// If we have PGP keys, perform the encryption
	if len(sc.PGPKeys) > 0 {
		hexEncodedShares := make([][]byte, len(unsealKeys))
		for i := range unsealKeys {
			hexEncodedShares[i] = []byte(hex.EncodeToString(unsealKeys[i]))
		}
		_, encryptedShares, err := pgpkeys.EncryptShares(hexEncodedShares, sc.PGPKeys)
		if err != nil {
			return nil, nil, err
		}
		unsealKeys = encryptedShares
	}

	return rootKey, unsealKeys, nil
}

// UnsealWithStoredKeys performs auto-unseal using stored keys. An error
// return value of "nil" implies the Warden instance is unsealed.
//
// Callers should attempt to retry any NonFatalErrors. Callers should
// not re-attempt fatal errors.
func (c *Core) UnsealWithStoredKeys(ctx context.Context) error {
	c.unsealWithStoredKeysLock.Lock()
	defer c.unsealWithStoredKeysLock.Unlock()

	if c.seal.BarrierType() == seal.WrapperTypeShamir {
		return nil
	}

	// Disallow auto-unsealing when migrating
	// if c.IsInSealMigrationMode(true) && !c.IsSealMigrated(true) {
	// 	return NewNonFatalError(errors.New("cannot auto-unseal during seal migration"))
	// }

	c.stateLock.Lock()
	defer c.stateLock.Unlock()

	sealed := c.Sealed()
	if !sealed {
		c.logger.Warn("attempted unseal with stored keys, but warden is already unsealed")
		return nil
	}

	c.logger.Info("stored unseal keys supported, attempting fetch")
	keys, err := c.seal.GetStoredKeys(ctx)
	if err != nil {
		return NewNonFatalError(fmt.Errorf("fetching stored unseal keys failed: %w", err))
	}

	// This usually happens when auto-unseal is configured, but the servers have
	// not been initialized yet.
	if len(keys) == 0 {
		return NewNonFatalError(errors.New("stored unseal keys are supported, but none were found: is the server initialized?"))
	}
	if len(keys) != 1 {
		return NewNonFatalError(errors.New("expected exactly one stored key"))
	}

	err = c.unsealInternal(ctx, keys[0])
	if err != nil {
		return NewNonFatalError(fmt.Errorf("unseal with stored key failed: %w", err))
	}

	if c.Sealed() {
		// This most likely means that the user configured Warden to only store a
		// subset of the required threshold of keys. We still consider this a
		// "success", since trying again would yield the same result.
		c.logger.Warn("warden still sealed after using stored unseal key")
	} else {
		c.logger.Info("unsealed with stored key")
	}

	return nil
}

// AutoInit is the first boot of a server whose config holds a bootstrap
// block, run by its unseal loop: one Pass every few seconds until the node is
// unsealed. The nodes of a cluster all start at once, and any of them may
// initialize; the HA init lock lets one through.
type AutoInit struct {
	c *Core

	// halfSince is when storage was first found with a keyring and no way to
	// unseal it (no seal config, or no stored key); zero while it isn't.
	// halfAfter is how long that lasts before it is reported: another node's
	// init passes through it for a moment. reported is set once it is.
	halfSince time.Time
	halfAfter time.Duration
	reported  bool
}

// NewAutoInit returns the first boot of c, for its unseal loop.
func (c *Core) NewAutoInit() *AutoInit {
	return &AutoInit{c: c, halfAfter: time.Minute}
}

// Pass is one pass of the unseal loop: storage not initialized is
// initialized, with no recovery key and no root token, which unseals the
// node; initialized storage is unsealed from its stored key. nil once the
// node is unsealed. Every error means "try again on the next pass", never
// "give up": another node initializing at the same moment, a seal or an IdP
// that isn't reachable yet. Storage left half-initialized by a first boot
// that stopped between the keyring and the stored key is reported once, as an
// error, and never unseals: repairing it is not automatic.
func (a *AutoInit) Pass(ctx context.Context) error {
	c := a.c
	if !c.Sealed() {
		return nil
	}
	if c.seal.BarrierType() == seal.WrapperTypeShamir {
		return errors.New("a Shamir seal is unsealed by hand: a server that initializes itself needs an auto-unseal seal")
	}
	init, err := c.Initialized(ctx)
	switch {
	case errors.Is(err, errBarrierWithoutSealConfig):
		a.half()
		return err
	case err != nil:
		return err
	case !init:
		a.halfSince = time.Time{}
		_, err := c.Initialize(ctx, &InitParams{
			BarrierConfig:  &SealConfig{SecretShares: 1, SecretThreshold: 1, StoredShares: 1},
			RecoveryConfig: &SealConfig{},
			SkipRootToken:  true,
		})
		if err != nil {
			return err
		}
		c.logger.Info("initialized from the bootstrap block: no root token was minted")
		if c.Sealed() {
			return errors.New("initialized; unsealing on the next pass")
		}
		return nil
	}
	if keys, err := c.seal.GetStoredKeys(ctx); err == nil && len(keys) == 0 {
		a.half()
		return errors.New("storage is initialized and holds no stored unseal key yet")
	}
	a.halfSince = time.Time{}
	if err := c.UnsealWithStoredKeys(ctx); err != nil {
		return err
	}
	if c.Sealed() {
		return errors.New("still sealed after using the stored unseal key")
	}
	return nil
}

// half notes a pass that found a keyring and no way to unseal it, and
// reports it once it has lasted halfAfter.
func (a *AutoInit) half() {
	now := time.Now()
	if a.halfSince.IsZero() {
		a.halfSince = now
	}
	if !a.reported && now.Sub(a.halfSince) >= a.halfAfter {
		a.reported = true
		a.c.logger.Error("storage is half-initialized: an earlier first boot stopped between writing the keyring and " +
			"the unseal key. Nothing else was written. Wipe the storage and start again.")
	}
}
