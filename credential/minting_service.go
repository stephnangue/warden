package credential

import (
	"context"
	"fmt"
	"time"

	"github.com/stephnangue/warden/logger"
)

// MintingService handles credential minting with automatic orphaned lease cleanup.
// It provides a focused abstraction for calling driver.MintCredential() and ensuring
// that any minted credentials are properly cleaned up if subsequent processing fails.
//
// Responsibilities:
//   - Call driver.MintCredential() to obtain raw credential data
//   - Automatically revoke orphaned leases if processing fails (deferred cleanup)
//   - Log minting failures and cleanup attempts
//   - Provide clean separation between minting and parsing/validation
//
// This component was extracted from Manager to:
//   - Improve testability (can test orphaned lease cleanup in isolation)
//   - Provide single responsibility (credential minting with cleanup)
//   - Enable future enhancements (retry logic, circuit breakers, etc.)
//   - Separate minting concerns from orchestration logic
type MintingService struct {
	logger *logger.GatedLogger
}

// NewMintingService creates a new MintingService instance
func NewMintingService(logger *logger.GatedLogger) *MintingService {
	return &MintingService{
		logger: logger,
	}
}

// MintWith is what a mint is made with besides its spec. Each field that is set
// asks the driver for the interface that takes it.
type MintWith struct {
	// Exchange is the caller-derived token-exchange inputs.
	Exchange *ExchangeInputs

	// Secret is the material fetched through credential chaining.
	Secret *SecretMaterial
}

// MintWithCleanup mints a credential and ensures orphaned leases are cleaned up on failure.
//
// The minting pipeline with automatic cleanup:
//  1. Decide whom the spec acts for (ResolveActingUser), if anyone
//  2. Call the driver's mint method for what the mint is made with
//  3. Register deferred cleanup handler for orphaned lease revocation
//  4. Call onSuccess callback with minted data (typically parse/validate)
//  5. If onSuccess succeeds, mark success and skip cleanup
//  6. If onSuccess fails, automatically revoke the lease at source
//
// Every mint for a request is made here, so step 1 reads the very spec the driver
// mints from, whichever path led to it. The test mint of a spec being written is
// not, and is skipped for a spec that acts for a user.
//
// This pattern prevents orphaned credentials from accumulating at sources:
//   - Vault leases that are never revoked
//   - AWS IAM users/access keys that are never deleted
//   - Azure service principal credentials that remain valid
//   - Database user accounts that are never dropped
//
// Parameters:
//   - ctx: Context for the minting operation
//   - driver: The source driver to mint credentials from
//   - spec: The credential spec defining minting parameters
//   - user: The verified user of the request, nil when it has none
//   - with: What the mint is made with. The driver must implement the interface
//     for it, or minting fails closed.
//   - onSuccess: Callback to process minted data (parse/validate)
//
// Returns the user the credential acts for, nil for a spec that acts for none, or
// an error if minting fails or if onSuccess callback fails
func (s *MintingService) MintWithCleanup(
	ctx context.Context,
	driver SourceDriver,
	spec *CredSpec,
	user *UserContext,
	with MintWith,
	onSuccess func(rawData, metadata map[string]interface{}, leaseTTL time.Duration, leaseID string) error,
) (*ActingUser, error) {
	// Step 1: Decide whom the spec acts for
	actingFor, err := ResolveActingUser(spec, user)
	if err != nil {
		return nil, err
	}

	// Step 2: Mint credential from driver
	rawData, metadata, leaseTTL, leaseID, err := mintFrom(ctx, driver, spec, actingFor, with)
	if err != nil {
		return nil, err
	}

	// Step 3: Register deferred cleanup for orphaned lease prevention
	// Track whether processing succeeds - if not, revoke the lease
	success := false
	defer func() {
		if !success && leaseID != "" {
			s.revokeOrphanedLease(ctx, driver, leaseID, spec.Source)
		}
	}()

	// Step 4: Call success handler to process minted data
	// This typically involves parsing and validating the credential
	if err := onSuccess(rawData, metadata, leaseTTL, leaseID); err != nil {
		return nil, err // Deferred cleanup will revoke the lease
	}

	// Step 5: Mark success to prevent deferred cleanup
	success = true
	return actingFor, nil
}

// mintFrom calls the one driver method that takes everything the mint is made
// with. A driver without it fails closed: falling back to another would drop the
// caller's token, mint a chained spec without its secret, or mint a credential
// that acts for the source itself where the spec acts for a user.
func mintFrom(ctx context.Context, driver SourceDriver, spec *CredSpec, actingFor *ActingUser, with MintWith) (rawData, metadata map[string]interface{}, leaseTTL time.Duration, leaseID string, err error) {
	what := "failed to fetch credential"
	switch {
	case actingFor != nil:
		um, ok := driver.(UserMinter)
		if !ok {
			return nil, nil, 0, "", fmt.Errorf("source driver %q does not mint credentials that act for a user", driver.Type())
		}
		if with.Exchange != nil || with.Secret != nil {
			return nil, nil, 0, "", fmt.Errorf("spec %q acts for a user, which neither token exchange nor secret_spec can be combined with", spec.Name)
		}
		rawData, metadata, leaseTTL, leaseID, err = um.MintCredentialForUser(ctx, spec, actingFor)

	case with.Exchange != nil && with.Secret != nil:
		cem, ok := driver.(ChainedExchangeMinter)
		if !ok {
			return nil, nil, 0, "", fmt.Errorf("source driver %q does not support secret_spec chaining with token exchange", driver.Type())
		}
		what = "failed to mint from secret with exchange"
		rawData, metadata, leaseTTL, leaseID, err = cem.MintCredentialWithExchangeFromSecret(ctx, spec, with.Exchange, *with.Secret)

	case with.Secret != nil:
		csm, ok := driver.(ChainedSecretMinter)
		if !ok {
			return nil, nil, 0, "", fmt.Errorf("source driver %q does not support secret_spec chaining", driver.Type())
		}
		what = "failed to mint from secret"
		rawData, metadata, leaseTTL, leaseID, err = csm.MintFromSecret(ctx, spec, *with.Secret)

	case with.Exchange != nil:
		em, ok := driver.(ExchangeMinter)
		if !ok {
			return nil, nil, 0, "", fmt.Errorf("source driver %q does not accept token-exchange inputs", driver.Type())
		}
		rawData, metadata, leaseTTL, leaseID, err = em.MintCredentialWithExchange(ctx, spec, with.Exchange)

	default:
		rawData, metadata, leaseTTL, leaseID, err = driver.MintCredential(ctx, spec)
	}
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("%s: %w", what, err)
	}
	return rawData, metadata, leaseTTL, leaseID, nil
}

// orphanRevokeTimeout bounds the revocation of a lease nothing else will track.
const orphanRevokeTimeout = 10 * time.Second

// revokeOrphanedLease attempts to revoke a lease that was minted but not successfully processed.
// This is a best-effort operation that logs errors but does not fail the overall operation.
// It runs on ctx's values (the namespace) without its cancellation, since a lease
// left here is never revoked by anything else and ctx may already be done.
func (s *MintingService) revokeOrphanedLease(ctx context.Context, driver SourceDriver, leaseID, sourceName string) {
	revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), orphanRevokeTimeout)
	defer cancel()

	gone, err := RevokeLease(revokeCtx, driver, leaseID)
	switch {
	case err != nil:
		s.logger.Warn("failed to revoke orphaned lease after issuance failure",
			logger.String("lease_id", leaseID),
			logger.String("source", sourceName),
			logger.Err(err))
	case gone:
		s.logger.Debug("orphaned lease was already gone at the source",
			logger.String("lease_id", leaseID),
			logger.String("source", sourceName))
	default:
		s.logger.Debug("revoked orphaned lease after issuance failure",
			logger.String("lease_id", leaseID),
			logger.String("source", sourceName))
	}
}
