package servertest_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tsclient "tailscale.com/client/tailscale/v2"
	_ "tailscale.com/feature/identityfederation"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// TestAPIv2FederatedIdentity_TailscaleSDKAndClient proves end-to-end
// interoperability with BOTH:
//  1. The official Tailscale Go v2 SDK (tailscale.com/client/tailscale/v2)
//     creating, reading, updating (SetFederatedIdentity), and deleting a
//     federated identity via /api/v2/tailnet/-/keys.
//  2. The stock Tailscale client's Workload Identity Federation feature
//     (tailscale.com/feature/identityfederation via tsnet.Server{ClientID, IDToken})
//     exchanging an ES256 OIDC JWT at POST /api/v2/oauth/token-exchange,
//     minting a tagged ephemeral auth key, and registering the node on Headscale.
func TestAPIv2FederatedIdentity_TailscaleSDKAndClient(t *testing.T) {
	t.Parallel()

	// Spin up a local TLS OIDC issuer signing ES256 (P-256) JWTs.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	var issuerURL string

	oidcMux := http.NewServeMux()
	oidcMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuerURL,
			"jwks_uri":                              issuerURL + "/jwks.json",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	oidcMux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		ecKey.X.FillBytes(xBytes)
		ecKey.Y.FillBytes(yBytes)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "EC",
				"crv": "P-256",
				"kid": "ec-1",
				"use": "sig",
				"alg": "ES256",
				"x":   base64.RawURLEncoding.EncodeToString(xBytes),
				"y":   base64.RawURLEncoding.EncodeToString(yBytes),
			}},
		})
	})

	oidcSrv := httptest.NewTLSServer(oidcMux)
	issuerURL = oidcSrv.URL
	t.Cleanup(oidcSrv.Close)

	signES256 := func(claims map[string]any) string {
		t.Helper()

		headerBytes, err := json.Marshal(map[string]string{
			"alg": "ES256",
			"typ": "JWT",
			"kid": "ec-1",
		})
		require.NoError(t, err)

		payloadBytes, err := json.Marshal(claims)
		require.NoError(t, err)

		signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
			base64.RawURLEncoding.EncodeToString(payloadBytes)

		digest := sha256.Sum256([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, digest[:])
		require.NoError(t, err)

		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])

		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	srv := servertest.NewServer(t,
		servertest.WithRealListener(),
		servertest.WithFederatedHTTPClient(oidcSrv.Client()),
	)
	setScopeMatrixPolicy(t, srv)

	adminKey, _, err := srv.State().CreateAPIKey(nil)
	require.NoError(t, err)

	baseURL, err := url.Parse(srv.URL)
	require.NoError(t, err)

	sdk := &tsclient.Client{
		BaseURL: baseURL,
		Tailnet: "-",
		APIKey:  adminKey,
	}

	// 1. Create a federated identity with the official Tailscale v2 SDK.
	created, err := sdk.Keys().CreateFederatedIdentity(t.Context(), tsclient.CreateFederatedIdentityRequest{
		Scopes:      []string{"auth_keys"},
		Tags:        []string{"tag:ci"},
		Issuer:      issuerURL,
		Subject:     "spiffe://sandboxes.example.com/org/org-1/sandbox/*",
		Audience:    srv.URL,
		Description: "wif-e2e",
		CustomClaimRules: map[string]string{
			"groups": "org-1:tailnet-*",
		},
	})
	require.NoError(t, err)
	require.NotEmpty(t, created.ID)
	assert.Equal(t, "federated", created.KeyType)
	assert.Equal(t, issuerURL, created.Issuer)
	assert.Equal(t, srv.URL, created.Audience)

	// 2. Update it via SetFederatedIdentity (PUT /api/v2/tailnet/-/keys/{id}).
	updated, err := sdk.Keys().SetFederatedIdentity(t.Context(), created.ID, tsclient.SetFederatedIdentityRequest{
		Scopes:      []string{"auth_keys"},
		Tags:        []string{"tag:ci"},
		Issuer:      issuerURL,
		Subject:     "spiffe://sandboxes.example.com/org/org-1/sandbox/*",
		Audience:    srv.URL,
		Description: "wif-e2e-updated",
		CustomClaimRules: map[string]string{
			"groups": "org-1:tailnet-*",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "wif-e2e-updated", updated.Description)

	// 3. Boot a stock tsnet.Server using ClientID + IDToken (no static key!).
	now := time.Now().UTC()
	idToken := signES256(map[string]any{
		"iss":    issuerURL,
		"sub":    "spiffe://sandboxes.example.com/org/org-1/sandbox/env-99",
		"aud":    srv.URL,
		"iat":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
		"groups": []string{"org-1:all", "org-1:tailnet-ci"},
	})

	ts := &tsnet.Server{
		Dir:           t.TempDir(),
		Hostname:      "wif-sandbox-99",
		ControlURL:    srv.URL,
		ClientID:      created.ID + "?ephemeral=true&preauthorized=true",
		IDToken:       idToken,
		AdvertiseTags: []string{"tag:ci"},
		Logf:          logger.Discard,
	}
	t.Cleanup(func() { _ = ts.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	status, err := ts.Up(ctx)
	require.NoError(t, err)
	require.NotNil(t, status)

	// Verify the node registered on Headscale with tag:ci and ephemeral=true.
	var found bool
	for _, n := range srv.State().ListNodes().All() {
		if n.Hostname() == "wif-sandbox-99" {
			found = true
			assert.Equal(t, []string{"tag:ci"}, n.Tags().AsSlice())
			assert.True(t, n.Ephemeral())
		}
	}
	require.True(t, found, "expected wif-sandbox-99 to register via workload identity federation")

	// 4. Delete via SDK and verify soft-revoke.
	require.NoError(t, sdk.Keys().Delete(t.Context(), created.ID))

	revoked, err := sdk.Keys().Get(t.Context(), created.ID)
	require.NoError(t, err)
	assert.True(t, revoked.Invalid)
}
