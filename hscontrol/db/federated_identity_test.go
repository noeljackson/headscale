package db

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestFederatedIdentityCRUDAndValidation(t *testing.T) {
	t.Parallel()

	hsdb, err := newSQLiteTestDB(t)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hsdb.Close() })

	// Create with default audience derived from AudienceBase.
	fi, err := hsdb.CreateFederatedIdentity(NewFederatedIdentity{
		Issuer:       "https://token.actions.githubusercontent.com",
		Subject:      "repo:example/app:ref:refs/heads/main",
		AudienceBase: "https://hs.example.com/",
		CustomClaimRules: map[string]string{
			"repository_owner": "example",
		},
		Scopes:      []string{"auth_keys", "auth_keys"},
		Tags:        []string{"tag:ci", "tag:ci"},
		Description: "github deploy",
	})
	require.NoError(t, err)
	require.NotEmpty(t, fi.ClientID)
	assert.Equal(t, "https://hs.example.com/"+fi.ClientID, fi.Audience)
	assert.Equal(t, []string{"auth_keys"}, fi.Scopes)
	assert.Equal(t, []string{"tag:ci"}, fi.Tags)
	assert.Equal(t, map[string]string{"repository_owner": "example"}, fi.CustomClaimRules)
	assert.NotNil(t, fi.CreatedAt)
	assert.NotNil(t, fi.UpdatedAt)
	assert.Nil(t, fi.Revoked)

	// Get and List return the stored record.
	got, err := hsdb.GetFederatedIdentityByClientID(fi.ClientID)
	require.NoError(t, err)
	assert.Equal(t, fi.Issuer, got.Issuer)
	assert.Equal(t, fi.Subject, got.Subject)
	assert.Equal(t, fi.Audience, got.Audience)
	assert.Equal(t, fi.CustomClaimRules, got.CustomClaimRules)

	all, err := hsdb.ListFederatedIdentities()
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, fi.ClientID, all[0].ClientID)

	// Validation errors.
	badCases := []struct {
		name string
		req  NewFederatedIdentity
		want error
	}{
		{
			name: "missing issuer",
			req:  NewFederatedIdentity{Subject: "sub", Scopes: []string{"devices:core:read"}},
			want: ErrFederatedIdentityInvalid,
		},
		{
			name: "http issuer rejected",
			req:  NewFederatedIdentity{Issuer: "http://issuer.example.com", Subject: "sub", Scopes: []string{"devices:core:read"}},
			want: ErrFederatedIdentityInvalid,
		},
		{
			name: "issuer with query rejected",
			req:  NewFederatedIdentity{Issuer: "https://issuer.example.com?foo=bar", Subject: "sub", Scopes: []string{"devices:core:read"}},
			want: ErrFederatedIdentityInvalid,
		},
		{
			name: "empty subject rejected",
			req:  NewFederatedIdentity{Issuer: "https://issuer.example.com", Subject: "  ", Scopes: []string{"devices:core:read"}},
			want: ErrFederatedIdentityInvalid,
		},
		{
			name: "reserved custom claim rejected",
			req: NewFederatedIdentity{
				Issuer:           "https://issuer.example.com",
				Subject:          "sub",
				CustomClaimRules: map[string]string{"iss": "*"},
				Scopes:           []string{"devices:core:read"},
			},
			want: ErrFederatedIdentityInvalid,
		},
		{
			name: "empty custom claim value rejected",
			req: NewFederatedIdentity{
				Issuer:           "https://issuer.example.com",
				Subject:          "sub",
				CustomClaimRules: map[string]string{"groups": ""},
				Scopes:           []string{"devices:core:read"},
			},
			want: ErrFederatedIdentityInvalid,
		},
		{
			name: "unknown scope rejected",
			req:  NewFederatedIdentity{Issuer: "https://issuer.example.com", Subject: "sub", Scopes: []string{"bogus"}},
			want: ErrOAuthClientScopeInvalid,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := hsdb.CreateFederatedIdentity(tc.req)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestFederatedIdentityTokensUpdateRevokeAndGC(t *testing.T) {
	t.Parallel()

	hsdb, err := newSQLiteTestDB(t)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hsdb.Close() })

	fi, err := hsdb.CreateFederatedIdentity(NewFederatedIdentity{
		Issuer:   "https://identity.example.com/orgs/org-1",
		Subject:  "spiffe://sandboxes.example.com/org/org-1/sandbox/*",
		Audience: "https://hs.example.com",
		Scopes:   []string{"auth_keys"},
		Tags:     []string{"tag:vm"},
	})
	require.NoError(t, err)

	// Mint and authenticate an access token bound to the federated identity.
	exp := time.Now().Add(time.Hour)
	tokStr, tok, err := hsdb.MintAccessToken(fi.ClientID, fi.Scopes, fi.Tags, &exp)
	require.NoError(t, err)

	authTok, err := hsdb.AuthenticateAccessToken(tokStr)
	require.NoError(t, err)
	assert.Equal(t, fi.ClientID, authTok.ClientID)
	assert.Equal(t, []string{"auth_keys"}, authTok.Scopes)
	assert.Equal(t, []string{"tag:vm"}, authTok.Tags)

	// The access token can act as Maker (holdCredential) for creating an auth key.
	err = hsdb.Write(func(tx *gorm.DB) error {
		_, _, err := CreatePreAuthKeyFrom(tx, NewPreAuthKey{
			Tags:  []string{"tag:vm"},
			Maker: tok.ID,
		})

		return err
	})
	require.NoError(t, err)

	// Updating description alone preserves active tokens.
	_, err = Write(hsdb.DB, func(tx *gorm.DB) (any, error) {
		return UpdateFederatedIdentityFrom(tx, UpdateFederatedIdentity{
			ClientID:    fi.ClientID,
			Issuer:      fi.Issuer,
			Subject:     fi.Subject,
			Audience:    fi.Audience,
			Scopes:      fi.Scopes,
			Tags:        fi.Tags,
			Description: "renamed",
		})
	})
	require.NoError(t, err)
	_, err = hsdb.AuthenticateAccessToken(tokStr)
	require.NoError(t, err)

	// Updating policy (subject/scopes/tags) invalidates previously minted tokens.
	_, err = Write(hsdb.DB, func(tx *gorm.DB) (any, error) {
		return UpdateFederatedIdentityFrom(tx, UpdateFederatedIdentity{
			ClientID: fi.ClientID,
			Issuer:   fi.Issuer,
			Subject:  "spiffe://sandboxes.example.com/org/org-1/sandbox/only-one",
			Audience: fi.Audience,
			Scopes:   fi.Scopes,
			Tags:     fi.Tags,
		})
	})
	require.NoError(t, err)
	_, err = hsdb.AuthenticateAccessToken(tokStr)
	require.ErrorIs(t, err, ErrAccessTokenNotFound)

	// Mint a fresh token, then revoke the federated identity.
	tokStr2, _, err := hsdb.MintAccessToken(fi.ClientID, fi.Scopes, fi.Tags, &exp)
	require.NoError(t, err)

	require.NoError(t, hsdb.RevokeFederatedIdentity(fi.ClientID))

	// Revocation deletes tokens and blocks future mints and updates.
	_, err = hsdb.AuthenticateAccessToken(tokStr2)
	require.Error(t, err)

	_, _, err = hsdb.MintAccessToken(fi.ClientID, fi.Scopes, fi.Tags, &exp)
	require.ErrorIs(t, err, ErrFederatedIdentityRevoked)

	_, err = Write(hsdb.DB, func(tx *gorm.DB) (any, error) {
		return UpdateFederatedIdentityFrom(tx, UpdateFederatedIdentity{
			ClientID: fi.ClientID,
			Issuer:   fi.Issuer,
			Subject:  fi.Subject,
			Audience: fi.Audience,
			Scopes:   fi.Scopes,
			Tags:     fi.Tags,
		})
	})
	require.ErrorIs(t, err, ErrFederatedIdentityRevoked)

	// Repeated revoke succeeds and keeps the original revoked timestamp.
	revoked, err := hsdb.GetFederatedIdentityByClientID(fi.ClientID)
	require.NoError(t, err)
	require.NotNil(t, revoked.Revoked)

	require.NoError(t, hsdb.RevokeFederatedIdentity(fi.ClientID))

	// DestroyRevokedCredentialsBefore reaps the revoked federated identity once past cutoff.
	reaped, err := hsdb.DestroyRevokedCredentialsBefore(revoked.Revoked.Add(-time.Minute))
	require.NoError(t, err)
	assert.Zero(t, reaped)

	reaped, err = hsdb.DestroyRevokedCredentialsBefore(revoked.Revoked.Add(time.Minute))
	require.NoError(t, err)
	assert.Equal(t, int64(1), reaped)

	_, err = hsdb.GetFederatedIdentityByClientID(fi.ClientID)
	require.ErrorIs(t, err, ErrFederatedIdentityNotFound)
}
