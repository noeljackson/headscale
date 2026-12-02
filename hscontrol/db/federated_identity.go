package db

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/util/multierr"
	"tailscale.com/util/rands"
	"tailscale.com/util/set"
)

var (
	ErrFederatedIdentityNotFound = fmt.Errorf("federated identity not found: %w", gorm.ErrRecordNotFound)
	ErrFederatedIdentityRevoked  = errors.New("federated identity revoked")
	ErrFederatedIdentityInvalid  = errors.New("federated identity invalid")
)

const (
	maxFederatedFieldLength = 512
	maxCustomClaimRules     = 50
)

// reservedCustomClaims cannot be matched via customClaimRules because they are
// enforced by dedicated fields (iss, sub, aud) or standard JWT verification
// (exp, nbf, iat).
var reservedCustomClaims = map[string]bool{
	"iss": true,
	"sub": true,
	"aud": true,
	"exp": true,
	"nbf": true,
	"iat": true,
}

const federatedIdentitiesDDLSQLite = `CREATE TABLE federated_identities(
  id integer PRIMARY KEY AUTOINCREMENT,
  client_id text NOT NULL,
  issuer text NOT NULL,
  subject text NOT NULL,
  audience text NOT NULL,
  custom_claim_rules text,
  scopes text,
  tags text,
  description text,
  user_id integer,
  created_at datetime,
  updated_at datetime,
  revoked datetime,

  CONSTRAINT fk_federated_identities_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
)`

const federatedIdentitiesDDLPostgres = `CREATE TABLE federated_identities(
  id bigserial PRIMARY KEY,
  client_id text NOT NULL,
  issuer text NOT NULL,
  subject text NOT NULL,
  audience text NOT NULL,
  custom_claim_rules text,
  scopes text,
  tags text,
  description text,
  user_id bigint,
  created_at timestamptz,
  updated_at timestamptz,
  revoked timestamptz,

  CONSTRAINT fk_federated_identities_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
)`

var federatedIdentityIndexes = []string{
	`CREATE UNIQUE INDEX idx_federated_identities_client_id ON federated_identities(client_id)`,
	`CREATE INDEX idx_federated_identities_user_id ON federated_identities(user_id)`,
}

// ensureFederatedIdentitiesTable creates the federated_identities table and
// its indexes in one transaction, and is a no-op once the table exists.
func ensureFederatedIdentitiesTable(tx *gorm.DB) error {
	if tx.Migrator().HasTable(&types.FederatedIdentity{}) {
		return nil
	}

	return tx.Transaction(createFederatedIdentitiesTable)
}

func createFederatedIdentitiesTable(tx *gorm.DB) error {
	ddl := federatedIdentitiesDDLSQLite
	if tx.Name() != "sqlite" {
		ddl = federatedIdentitiesDDLPostgres
	}

	err := tx.Exec(ddl).Error
	if err != nil {
		return fmt.Errorf("creating federated_identities table: %w", err)
	}

	for _, stmt := range federatedIdentityIndexes {
		err := tx.Exec(stmt).Error
		if err != nil {
			return fmt.Errorf("creating federated_identities index: %w", err)
		}
	}

	return nil
}

// NewFederatedIdentity describes a federated identity to create.
type NewFederatedIdentity struct {
	Issuer           string
	Subject          string
	Audience         string
	AudienceBase     string
	CustomClaimRules map[string]string
	Scopes, Tags     []string
	Description      string
	CreatedBy        *types.UserID
	Created          time.Time
	Maker            uint64
}

// UpdateFederatedIdentity describes a full replacement update for an existing
// federated identity (PUT /api/v2/tailnet/{tailnet}/keys/{keyId}).
type UpdateFederatedIdentity struct {
	ClientID         string
	Issuer           string
	Subject          string
	Audience         string
	AudienceBase     string
	CustomClaimRules map[string]string
	Scopes, Tags     []string
	Description      string
	Updated          time.Time
	Maker            uint64
}

func validateFederatedIssuer(issuer string) error {
	if issuer == "" {
		return fmt.Errorf("%w: issuer is required", ErrFederatedIdentityInvalid)
	}

	if len(issuer) > maxFederatedFieldLength {
		return fmt.Errorf("%w: issuer exceeds %d characters", ErrFederatedIdentityInvalid, maxFederatedFieldLength)
	}

	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: issuer must be a valid https URL", ErrFederatedIdentityInvalid)
	}

	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: issuer must not contain userinfo, query parameters, or fragments", ErrFederatedIdentityInvalid)
	}

	return nil
}

func validateFederatedSubject(subject string) error {
	if strings.TrimSpace(subject) == "" {
		return fmt.Errorf("%w: subject is required", ErrFederatedIdentityInvalid)
	}

	if len(subject) > maxFederatedFieldLength {
		return fmt.Errorf("%w: subject exceeds %d characters", ErrFederatedIdentityInvalid, maxFederatedFieldLength)
	}

	return nil
}

func validateFederatedAudience(audience string) error {
	if strings.TrimSpace(audience) == "" {
		return fmt.Errorf("%w: audience is required", ErrFederatedIdentityInvalid)
	}

	if len(audience) > maxFederatedFieldLength {
		return fmt.Errorf("%w: audience exceeds %d characters", ErrFederatedIdentityInvalid, maxFederatedFieldLength)
	}

	return nil
}

func validateCustomClaimRules(rules map[string]string) error {
	if len(rules) > maxCustomClaimRules {
		return fmt.Errorf("%w: at most %d customClaimRules are allowed", ErrFederatedIdentityInvalid, maxCustomClaimRules)
	}

	var errs []error

	for k, v := range rules {
		if strings.TrimSpace(k) == "" {
			errs = append(errs, fmt.Errorf("%w: customClaimRules key must not be empty", ErrFederatedIdentityInvalid))
			continue
		}

		if reservedCustomClaims[k] {
			errs = append(errs, fmt.Errorf("%w: customClaimRules cannot match reserved claim %q", ErrFederatedIdentityInvalid, k))
		}

		if len(k) > maxFederatedFieldLength {
			errs = append(errs, fmt.Errorf("%w: customClaimRules key %q exceeds %d characters", ErrFederatedIdentityInvalid, k, maxFederatedFieldLength))
		}

		if v == "" {
			errs = append(errs, fmt.Errorf("%w: customClaimRules value for %q must not be empty", ErrFederatedIdentityInvalid, k))
		}

		if len(v) > maxFederatedFieldLength {
			errs = append(errs, fmt.Errorf("%w: customClaimRules value for %q exceeds %d characters", ErrFederatedIdentityInvalid, k, maxFederatedFieldLength))
		}
	}

	return multierr.New(errs...)
}

func defaultFederatedAudience(audience, audienceBase, clientID string) string {
	if audience != "" {
		return audience
	}

	base := strings.TrimRight(audienceBase, "/")
	if base != "" {
		return base + "/" + clientID
	}

	return clientID
}

// CreateFederatedIdentity creates a new [types.FederatedIdentity].
func (hsdb *HSDatabase) CreateFederatedIdentity(c NewFederatedIdentity) (*types.FederatedIdentity, error) {
	return Write(hsdb.DB, func(tx *gorm.DB) (*types.FederatedIdentity, error) {
		return CreateFederatedIdentityFrom(tx, c)
	})
}

// CreateFederatedIdentityFrom validates and stores a new federated identity in tx.
func CreateFederatedIdentityFrom(tx *gorm.DB, c NewFederatedIdentity) (*types.FederatedIdentity, error) {
	tags, err := validateACLTags(c.Tags)
	if err != nil {
		return nil, err
	}

	err = validateScopes(c.Scopes)
	if err != nil {
		return nil, err
	}

	err = validateFederatedIssuer(c.Issuer)
	if err != nil {
		return nil, err
	}

	err = validateFederatedSubject(c.Subject)
	if err != nil {
		return nil, err
	}

	err = validateCustomClaimRules(c.CustomClaimRules)
	if err != nil {
		return nil, err
	}

	var maker *types.User
	if c.CreatedBy != nil {
		maker, err = holdUser(tx, *c.CreatedBy)
		if errors.Is(err, ErrUserNotFound) {
			maker, err = nil, nil
		}

		if err != nil {
			return nil, err
		}
	}

	err = holdCredential(tx, c.Maker)
	if err != nil {
		return nil, err
	}

	clientID, err := nextFederatedClientID(tx)
	if err != nil {
		return nil, err
	}

	audience := defaultFederatedAudience(c.Audience, c.AudienceBase, clientID)

	err = validateFederatedAudience(audience)
	if err != nil {
		return nil, err
	}

	scopes := set.SetOf(c.Scopes).Slice()
	slices.Sort(scopes)

	now := c.Created
	if now.IsZero() {
		now = time.Now().UTC()
	}

	fi := types.FederatedIdentity{
		ClientID:         clientID,
		Issuer:           c.Issuer,
		Subject:          c.Subject,
		Audience:         audience,
		CustomClaimRules: maps.Clone(c.CustomClaimRules),
		Scopes:           scopes,
		Tags:             tags,
		Description:      c.Description,
		CreatedAt:        &now,
		UpdatedAt:        &now,
	}

	if maker != nil {
		fi.UserID = &maker.ID
	}

	err = tx.Create(&fi).Error
	if err != nil {
		return nil, fmt.Errorf("saving federated identity: %w", err)
	}

	fi.User = maker

	return &fi, nil
}

// nextFederatedClientID generates a fresh 12-hex-char client ID that collides
// with neither existing federated identities nor OAuth clients.
func nextFederatedClientID(tx *gorm.DB) (string, error) {
	for range 10 {
		candidate := rands.HexString(keyIdentifierLength)

		var oauthCount int64

		err := tx.Model(&types.Credential{}).
			Where("kind = ? AND identifier = ?", types.CredentialOAuthClient, candidate).
			Count(&oauthCount).Error
		if err != nil {
			return "", fmt.Errorf("checking oauth client id uniqueness: %w", err)
		}

		if oauthCount > 0 {
			continue
		}

		var fedCount int64

		err = tx.Model(&types.FederatedIdentity{}).
			Where("client_id = ?", candidate).
			Count(&fedCount).Error
		if err != nil {
			return "", fmt.Errorf("checking federated identity id uniqueness: %w", err)
		}

		if fedCount == 0 {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("%w: could not allocate unique client id", ErrFederatedIdentityInvalid)
}

// UpdateFederatedIdentityFrom replaces the mutable configuration of an
// unrevoked federated identity in tx. If trust rules, scopes, or tags change,
// any access tokens previously minted for this identity are deleted in the
// same transaction so no token keeps stale privileges.
func UpdateFederatedIdentityFrom(tx *gorm.DB, u UpdateFederatedIdentity) (*types.FederatedIdentity, error) {
	tags, err := validateACLTags(u.Tags)
	if err != nil {
		return nil, err
	}

	err = validateScopes(u.Scopes)
	if err != nil {
		return nil, err
	}

	err = validateFederatedIssuer(u.Issuer)
	if err != nil {
		return nil, err
	}

	err = validateFederatedSubject(u.Subject)
	if err != nil {
		return nil, err
	}

	err = validateCustomClaimRules(u.CustomClaimRules)
	if err != nil {
		return nil, err
	}

	err = holdCredential(tx, u.Maker)
	if err != nil {
		return nil, err
	}

	var fi types.FederatedIdentity

	err = tx.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		First(&fi, "client_id = ?", u.ClientID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrFederatedIdentityNotFound
	}

	if err != nil {
		return nil, fmt.Errorf("looking up federated identity: %w", err)
	}

	if fi.Revoked != nil {
		return nil, ErrFederatedIdentityRevoked
	}

	audience := defaultFederatedAudience(u.Audience, u.AudienceBase, fi.ClientID)

	err = validateFederatedAudience(audience)
	if err != nil {
		return nil, err
	}

	scopes := set.SetOf(u.Scopes).Slice()
	slices.Sort(scopes)

	now := u.Updated
	if now.IsZero() {
		now = time.Now().UTC()
	}

	policyChanged := fi.Issuer != u.Issuer ||
		fi.Subject != u.Subject ||
		fi.Audience != audience ||
		!maps.Equal(fi.CustomClaimRules, u.CustomClaimRules) ||
		!slices.Equal(fi.Scopes, scopes) ||
		!slices.Equal(fi.Tags, tags)

	fi.Issuer = u.Issuer
	fi.Subject = u.Subject
	fi.Audience = audience
	fi.CustomClaimRules = maps.Clone(u.CustomClaimRules)
	fi.Scopes = scopes
	fi.Tags = tags
	fi.Description = u.Description
	fi.UpdatedAt = &now

	err = tx.Save(&fi).Error
	if err != nil {
		return nil, fmt.Errorf("updating federated identity: %w", err)
	}

	if policyChanged {
		err = tx.Where("kind = ? AND client_id = ?", types.CredentialOAuthToken, fi.ClientID).
			Delete(&types.Credential{}).Error
		if err != nil {
			return nil, fmt.Errorf("revoking access tokens for updated federated identity: %w", err)
		}
	}

	return &fi, nil
}

// GetFederatedIdentityByClientID returns a [types.FederatedIdentity] by its
// public client id (revoked or not).
func (hsdb *HSDatabase) GetFederatedIdentityByClientID(clientID string) (*types.FederatedIdentity, error) {
	return GetFederatedIdentityByClientID(hsdb.DB, clientID)
}

// GetFederatedIdentityByClientID is [HSDatabase.GetFederatedIdentityByClientID]
// in rx.
func GetFederatedIdentityByClientID(rx *gorm.DB, clientID string) (*types.FederatedIdentity, error) {
	var fi types.FederatedIdentity

	err := rx.First(&fi, "client_id = ?", clientID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrFederatedIdentityNotFound
	}

	if err != nil {
		return nil, err
	}

	return &fi, nil
}

// ListFederatedIdentities returns every [types.FederatedIdentity] (revoked or not).
func (hsdb *HSDatabase) ListFederatedIdentities() ([]types.FederatedIdentity, error) {
	var identities []types.FederatedIdentity

	err := hsdb.DB.Order("id ASC").Find(&identities).Error
	if err != nil {
		return nil, err
	}

	return identities, nil
}

// RevokeFederatedIdentity soft-revokes a federated identity and deletes all
// access tokens it issued in the same transaction.
func (hsdb *HSDatabase) RevokeFederatedIdentity(clientID string) error {
	return hsdb.Write(func(tx *gorm.DB) error {
		return revokeFederatedIdentity(tx, clientID)
	})
}

func revokeFederatedIdentity(tx *gorm.DB, clientID string) error {
	res := tx.Model(&types.FederatedIdentity{}).
		Where("client_id = ?", clientID).
		Update("revoked", gorm.Expr("COALESCE(revoked, ?)", revokedNow()))
	if res.Error != nil {
		return res.Error
	}

	if res.RowsAffected == 0 {
		return ErrFederatedIdentityNotFound
	}

	err := tx.Where("kind = ? AND client_id = ?", types.CredentialOAuthToken, clientID).
		Delete(&types.Credential{}).Error
	if err != nil {
		return fmt.Errorf("deleting federated identity access tokens: %w", err)
	}

	return nil
}

// holdFederatedIdentityRow locks an unrevoked federated identity row so a
// concurrent revoke waits until this transaction commits.
func holdFederatedIdentityRow(tx *gorm.DB, clientID string) error {
	res := tx.Model(&types.FederatedIdentity{}).
		Where("client_id = ? AND revoked IS NULL", clientID).
		Update("revoked", gorm.Expr("revoked"))
	if res.Error != nil {
		return fmt.Errorf("holding federated identity: %w", res.Error)
	}

	if res.RowsAffected == 0 {
		return ErrCredentialEnded
	}

	return nil
}

// destroyRevokedFederatedIdentitiesBefore removes every federated identity
// revoked before cutoff.
func (hsdb *HSDatabase) destroyRevokedFederatedIdentitiesBefore(cutoff time.Time) (int64, error) {
	var (
		total int64
		after uint64
	)

	for {
		var seen int

		n, err := Write(hsdb.DB, func(tx *gorm.DB) (int, error) {
			var rows []types.FederatedIdentity

			err := tx.Model(&types.FederatedIdentity{}).
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate, Options: clause.LockingOptionsSkipLocked}).
				Select("id", "revoked").
				Where("revoked IS NOT NULL AND id > ?", after).
				Order("id").Limit(idsPerStatement).Find(&rows).Error
			if err != nil || len(rows) == 0 {
				return 0, err
			}

			seen, after = len(rows), rows[len(rows)-1].ID

			var ids []uint64
			for _, r := range rows {
				if r.Revoked.Before(cutoff) {
					ids = append(ids, r.ID)
				}
			}

			if len(ids) == 0 {
				return 0, nil
			}

			return len(ids), tx.Delete(&types.FederatedIdentity{}, ids).Error
		})
		if err != nil {
			return total, err
		}

		total += int64(n)

		if seen < idsPerStatement {
			return total, nil
		}
	}
}
