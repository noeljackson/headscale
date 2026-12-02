package types

import (
	"time"

	"github.com/rs/zerolog"
)

// FederatedIdentity is a Workload Identity Federation (WIF) OAuth 2.0
// principal. Unlike [OAuthClient], it holds no static secret: a workload
// presents a signed OIDC ID token (JWT) from [Issuer] whose subject, audience,
// and [CustomClaimRules] match, and Headscale exchanges that JWT for a
// short-lived [OAuthAccessToken] bounded to [Scopes] and [Tags].
type FederatedIdentity struct {
	ID uint64 `gorm:"primary_key"`

	// ClientID is the public identifier passed as client_id in
	// POST /api/v2/oauth/token-exchange and as {keyId} in
	// /api/v2/tailnet/-/keys/{keyId}.
	ClientID string `gorm:"uniqueIndex"`

	// Issuer is the OIDC issuer URL matched against the JWT iss claim and used
	// to discover the issuer's JWKS via /.well-known/openid-configuration.
	Issuer string

	// Subject is a glob pattern (supporting '*') matched against the JWT sub
	// claim.
	Subject string

	// Audience is the expected JWT aud claim. Defaults to
	// "<server_url>/<client_id>" when omitted on creation.
	Audience string

	// CustomClaimRules maps JWT claim names to glob patterns (supporting '*').
	// Every configured rule must match for token exchange to succeed. For array
	// claims (for example a groups list), the rule matches if any string element
	// matches the pattern.
	CustomClaimRules map[string]string `gorm:"serializer:json"`

	Scopes []string `gorm:"serializer:json"`
	Tags   []string `gorm:"serializer:json"`

	Description string

	// UserID records who created the federated identity; cleared when the user
	// is deleted.
	UserID *uint
	User   *User `gorm:"constraint:OnDelete:SET NULL;"`

	CreatedAt *time.Time
	UpdatedAt *time.Time
	Revoked   *time.Time
}

// MarshalZerologObject implements [zerolog.LogObjectMarshaler] for safe logging.
func (f *FederatedIdentity) MarshalZerologObject(e *zerolog.Event) {
	if f == nil {
		return
	}

	e.Uint64("federated_identity_id", f.ID)

	if f.ClientID != "" {
		e.Str("client_id", f.ClientID)
	}

	if f.Issuer != "" {
		e.Str("issuer", f.Issuer)
	}

	if f.Subject != "" {
		e.Str("subject", f.Subject)
	}

	if f.Audience != "" {
		e.Str("audience", f.Audience)
	}

	if len(f.Scopes) > 0 {
		e.Strs("scopes", f.Scopes)
	}

	if len(f.Tags) > 0 {
		e.Strs("tags", f.Tags)
	}

	if f.Revoked != nil {
		e.Time("revoked", *f.Revoked)
	}
}
