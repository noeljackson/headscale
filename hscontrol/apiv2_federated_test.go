package hscontrol

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testOIDCIssuer struct {
	server *httptest.Server
	issuer string
	ecKey  *ecdsa.PrivateKey
	rsaKey *rsa.PrivateKey
}

func newTestOIDCIssuer(t *testing.T, pathPrefix string) *testOIDCIssuer {
	t.Helper()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	iss := &testOIDCIssuer{
		ecKey:  ecKey,
		rsaKey: rsaKey,
	}

	mux := http.NewServeMux()
	mux.HandleFunc(pathPrefix+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                iss.issuer,
			"jwks_uri":                              iss.issuer + "/jwks.json",
			"id_token_signing_alg_values_supported": []string{"ES256", "RS256"},
		})
	})
	mux.HandleFunc(pathPrefix+"/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		ecKey.X.FillBytes(xBytes)
		ecKey.Y.FillBytes(yBytes)

		eBytes := big.NewInt(int64(rsaKey.E)).Bytes()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "EC",
					"crv": "P-256",
					"kid": "ec-1",
					"use": "sig",
					"alg": "ES256",
					"x":   base64.RawURLEncoding.EncodeToString(xBytes),
					"y":   base64.RawURLEncoding.EncodeToString(yBytes),
				},
				{
					"kty": "RSA",
					"kid": "rsa-1",
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		})
	})

	iss.server = httptest.NewTLSServer(mux)
	iss.issuer = iss.server.URL + pathPrefix
	t.Cleanup(iss.server.Close)

	return iss
}

func (iss *testOIDCIssuer) signES256(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()

	if key == nil {
		key = iss.ecKey
	}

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
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)

	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (iss *testOIDCIssuer) signRS256(t *testing.T, claims map[string]any) string {
	t.Helper()

	headerBytes, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": "rsa-1",
	})
	require.NoError(t, err)

	payloadBytes, err := json.Marshal(claims)
	require.NoError(t, err)

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, iss.rsaKey, crypto.SHA256, digest[:])
	require.NoError(t, err)

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signUnsignedOrHS256(t *testing.T, alg string, claims map[string]any) string {
	t.Helper()

	headerBytes, err := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	require.NoError(t, err)

	payloadBytes, err := json.Marshal(claims)
	require.NoError(t, err)

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)

	if alg == "none" {
		return signingInput + "."
	}

	mac := hmac.New(sha256.New, []byte("super-secret"))
	mac.Write([]byte(signingInput))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func newFederatedTestServer(t *testing.T, oidcHTTPClient *http.Client) (*Headscale, string, string) {
	t.Helper()

	app := createTestApp(t)

	const pol = `{"tagOwners":{"tag:a":[],"tag:b":[],"tag:ci":[],"tag:vm":[],"tag:other":[]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`

	_, err := app.state.SetPolicy([]byte(pol))
	require.NoError(t, err)
	_, err = app.state.SetPolicyInDB(pol)
	require.NoError(t, err)
	_, err = app.state.ReloadPolicy()
	require.NoError(t, err)

	mux, _ := apiv2.Handler(apiv2.Backend{
		State:      app.state,
		Change:     app.Change,
		Cfg:        app.cfg,
		HTTPClient: oidcHTTPClient,
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	adminKey, _, err := app.state.CreateAPIKey(nil)
	require.NoError(t, err)

	return app, srv.URL, adminKey
}

func exchangeFederatedToken(t *testing.T, baseURL string, form url.Values) (int, http.Header, map[string]any) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		baseURL+"/api/v2/oauth/token-exchange", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var m map[string]any
	_ = json.Unmarshal(data, &m)

	return resp.StatusCode, resp.Header, m
}

func TestAPIv2FederatedIdentity_CRUDAndScopes(t *testing.T) {
	t.Parallel()

	oidcSrv := newTestOIDCIssuer(t, "/orgs/org-demo")
	_, baseURL, admin := newFederatedTestServer(t, oidcSrv.server.Client())
	keysURL := baseURL + "/api/v2/tailnet/-/keys"

	// Create federated identity via POST /api/v2/tailnet/-/keys.
	st, body := apiPost(t, keysURL, admin, apiv2.CreateKeyRequest{
		KeyType: "federated",
		Scopes:  []string{"auth_keys"},
		Tags:    []string{"tag:vm"},
		Issuer:  oidcSrv.issuer,
		Subject: "spiffe://sandboxes.example.com/org/org-demo/sandbox/*",
		CustomClaimRules: map[string]string{
			"groups": "org-demo:tailnet-*",
		},
		Description: "sandbox-wif",
	})
	require.Equalf(t, http.StatusOK, st, "create federated identity: %s", body)

	var created apiv2.Key
	require.NoError(t, json.Unmarshal(body, &created))
	assert.Equal(t, "federated", created.KeyType)
	assert.NotEmpty(t, created.ID)
	assert.Empty(t, created.Key, "federated identities never return a static secret")
	assert.Equal(t, oidcSrv.issuer, created.Issuer)
	assert.Equal(t, "spiffe://sandboxes.example.com/org/org-demo/sandbox/*", created.Subject)
	assert.Contains(t, created.Audience, created.ID)
	assert.Equal(t, map[string]string{"groups": "org-demo:tailnet-*"}, created.CustomClaimRules)
	assert.Equal(t, []string{"auth_keys"}, created.Scopes)
	assert.Equal(t, []string{"tag:vm"}, created.Tags)
	assert.NotNil(t, created.Updated)

	// GET by ID returns the federated identity.
	st, body = apiReq(t, http.MethodGet, keysURL+"/"+created.ID, admin, nil)
	require.Equalf(t, http.StatusOK, st, "%s", body)

	var got apiv2.Key
	require.NoError(t, json.Unmarshal(body, &got))
	assert.Equal(t, created.ID, got.ID)
	assert.Equal(t, "federated", got.KeyType)
	assert.Equal(t, created.Audience, got.Audience)

	// List: admin sees federated identities only with all=true; oauth_keys:read sees them without all=true.
	hasID := func(bearer, query string) bool {
		st, b := apiReq(t, http.MethodGet, keysURL+query, bearer, nil)
		require.Equalf(t, http.StatusOK, st, "%s", b)

		var out struct{ Keys []apiv2.Key }
		require.NoError(t, json.Unmarshal(b, &out))

		for _, k := range out.Keys {
			if k.ID == created.ID {
				return true
			}
		}

		return false
	}

	assert.False(t, hasID(admin, ""), "admin without all=true omits federated identities")
	assert.True(t, hasID(admin, "?all=true"), "admin with all=true lists federated identities")

	_, oauthReadSecret := createClient(t, baseURL, admin, []string{"oauth_keys:read"}, nil)
	oauthReadTok := tokenFor(t, baseURL, oauthReadSecret)
	assert.True(t, hasID(oauthReadTok, ""), "oauth_keys:read lists federated identities")

	// Scope checks: oauth_keys:read cannot PUT or DELETE (403); auth_keys:read gets 404 (no oracle).
	st, _ = apiReq(t, http.MethodPut, keysURL+"/"+created.ID, oauthReadTok, apiv2.CreateKeyRequest{
		KeyType: "federated",
		Scopes:  []string{"auth_keys"},
		Tags:    []string{"tag:vm"},
		Issuer:  oidcSrv.issuer,
		Subject: "sub",
	})
	assert.Equal(t, http.StatusForbidden, st)

	st, _ = apiReq(t, http.MethodDelete, keysURL+"/"+created.ID, oauthReadTok, nil)
	assert.Equal(t, http.StatusForbidden, st)

	_, authReadSecret := createClient(t, baseURL, admin, []string{"auth_keys:read"}, []string{"tag:vm"})
	authReadTok := tokenFor(t, baseURL, authReadSecret)

	st, _ = apiReq(t, http.MethodGet, keysURL+"/"+created.ID, authReadTok, nil)
	assert.Equal(t, http.StatusNotFound, st, "no existence oracle for token without oauth_keys:read")

	st, _ = apiReq(t, http.MethodPut, keysURL+"/"+created.ID, authReadTok, apiv2.CreateKeyRequest{
		KeyType: "federated",
		Scopes:  []string{"auth_keys"},
		Tags:    []string{"tag:vm"},
		Issuer:  oidcSrv.issuer,
		Subject: "sub",
	})
	assert.Equal(t, http.StatusNotFound, st)

	// PUT updates the federated identity.
	st, body = apiReq(t, http.MethodPut, keysURL+"/"+created.ID, admin, apiv2.CreateKeyRequest{
		KeyType:     "federated",
		Scopes:      []string{"auth_keys"},
		Tags:        []string{"tag:ci"},
		Issuer:      oidcSrv.issuer,
		Subject:     "spiffe://sandboxes.example.com/org/org-demo/sandbox/prod-*",
		Audience:    "https://control.example.com",
		Description: "sandbox-wif-updated",
	})
	require.Equalf(t, http.StatusOK, st, "update federated identity: %s", body)

	var updated apiv2.Key
	require.NoError(t, json.Unmarshal(body, &updated))
	assert.Equal(t, created.ID, updated.ID)
	assert.Equal(t, "https://control.example.com", updated.Audience)
	assert.Equal(t, []string{"tag:ci"}, updated.Tags)
	assert.Equal(t, "sandbox-wif-updated", updated.Description)
	assert.Empty(t, updated.CustomClaimRules)

	// Undefined tag is refused.
	st, _ = apiPost(t, keysURL, admin, apiv2.CreateKeyRequest{
		KeyType: "federated",
		Scopes:  []string{"auth_keys"},
		Tags:    []string{"tag:not-in-policy"},
		Issuer:  oidcSrv.issuer,
		Subject: "sub",
	})
	assert.Equal(t, http.StatusBadRequest, st)

	// DELETE soft-revokes: stays readable with invalid=true, vanishes from list, repeated DELETE succeeds.
	st, body = apiReq(t, http.MethodDelete, keysURL+"/"+created.ID, admin, nil)
	require.Equalf(t, http.StatusOK, st, "%s", body)

	st, body = apiReq(t, http.MethodGet, keysURL+"/"+created.ID, admin, nil)
	require.Equalf(t, http.StatusOK, st, "%s", body)

	var revoked apiv2.Key
	require.NoError(t, json.Unmarshal(body, &revoked))
	assert.True(t, revoked.Invalid)
	assert.NotNil(t, revoked.Revoked)

	assert.False(t, hasID(admin, "?all=true"), "revoked federated identity is omitted from list")

	st, _ = apiReq(t, http.MethodDelete, keysURL+"/"+created.ID, admin, nil)
	assert.Equal(t, http.StatusOK, st, "repeated DELETE is idempotent")
}

func TestAPIv2FederatedIdentity_TokenExchange(t *testing.T) {
	t.Parallel()

	oidcSrv := newTestOIDCIssuer(t, "/orgs/org-demo")
	_, baseURL, admin := newFederatedTestServer(t, oidcSrv.server.Client())
	keysURL := baseURL + "/api/v2/tailnet/-/keys"

	// Create a federated identity mirroring a SPIFFE + ES256 sandbox identity
	// with a multi-valued groups claim rule and custom audience.
	st, body := apiPost(t, keysURL, admin, apiv2.CreateKeyRequest{
		KeyType:  "federated",
		Scopes:   []string{"auth_keys"},
		Tags:     []string{"tag:vm", "tag:ci"},
		Issuer:   oidcSrv.issuer,
		Subject:  "spiffe://sandboxes.example.com/org/org-demo/sandbox/*",
		Audience: "https://control.example.com",
		CustomClaimRules: map[string]string{
			"groups": "org-demo:tailnet-*",
		},
	})
	require.Equalf(t, http.StatusOK, st, "%s", body)

	var fi apiv2.Key
	require.NoError(t, json.Unmarshal(body, &fi))

	now := time.Now().UTC()
	validClaims := func() map[string]any {
		return map[string]any{
			"iss":    oidcSrv.issuer,
			"sub":    "spiffe://sandboxes.example.com/org/org-demo/sandbox/env-42",
			"aud":    "https://control.example.com",
			"iat":    now.Add(-time.Minute).Unix(),
			"exp":    now.Add(5 * time.Minute).Unix(),
			"groups": []string{"org-demo:all", "org-demo:tailnet-cw-vm"},
		}
	}

	// 1. ES256 token exchange using grant_type=authorization_code (the exact
	// form sent by tailscale.com/feature/identityfederation via x/oauth2).
	esJWT := oidcSrv.signES256(t, nil, validClaims())
	st, hdr, m := exchangeFederatedToken(t, baseURL, url.Values{
		"grant_type": {"authorization_code"},
		"code":       {""},
		"client_id":  {fi.ID},
		"jwt":        {esJWT},
	})
	require.Equalf(t, http.StatusOK, st, "es256 exchange: %v", m)
	assert.Equal(t, "no-store", hdr.Get("Cache-Control"))
	assert.Equal(t, "Bearer", m["token_type"])
	assert.InDelta(t, 3600, m["expires_in"], 0)
	assert.Equal(t, "auth_keys", m["scope"])
	assert.Equal(t, "tag:ci tag:vm", m["tags"])

	accessTok, _ := m["access_token"].(string)
	require.True(t, strings.HasPrefix(accessTok, "hskey-oauthtok-"))

	// The minted access token can create a tagged auth key within its grant,
	// and is refused for tags outside its grant.
	assert.Equal(t, http.StatusOK, createTaggedKey(t, baseURL, accessTok, []string{"tag:vm"}))
	assert.Equal(t, http.StatusBadRequest, createTaggedKey(t, baseURL, accessTok, []string{"tag:other"}))

	// 2. RS256 token exchange using RFC 8693 grant_type and scope/tag narrowing.
	rsJWT := oidcSrv.signRS256(t, validClaims())
	st, _, m = exchangeFederatedToken(t, baseURL, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":  {fi.ID},
		"jwt":        {rsJWT},
		"scope":      {"auth_keys"},
		"tags":       {"tag:vm"},
	})
	require.Equalf(t, http.StatusOK, st, "rs256 exchange: %v", m)
	assert.Equal(t, "tag:vm", m["tags"])

	// Scope escalation and disallowed tag narrowing are refused.
	st, _, m = exchangeFederatedToken(t, baseURL, url.Values{
		"client_id": {fi.ID},
		"jwt":       {esJWT},
		"scope":     {"all"},
	})
	assert.Equal(t, http.StatusBadRequest, st)
	assert.Equal(t, "invalid_scope", m["error"])

	st, _, m = exchangeFederatedToken(t, baseURL, url.Values{
		"client_id": {fi.ID},
		"jwt":       {esJWT},
		"tags":      {"tag:other"},
	})
	assert.Equal(t, http.StatusBadRequest, st)
	assert.Equal(t, "invalid_target", m["error"])

	// 3. Negative security cases.
	untrustedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	expiredClaims := validClaims()
	expiredClaims["exp"] = now.Add(-time.Minute).Unix()

	wrongAudClaims := validClaims()
	wrongAudClaims["aud"] = "https://other.example.com"

	wrongIssClaims := validClaims()
	wrongIssClaims["iss"] = "https://evil.example.com"

	wrongSubClaims := validClaims()
	wrongSubClaims["sub"] = "spiffe://sandboxes.example.com/org/other-org/sandbox/env-42"

	wrongGroupClaims := validClaims()
	wrongGroupClaims["groups"] = []string{"org-demo:all", "org-demo:other"}

	missingGroupClaims := validClaims()
	delete(missingGroupClaims, "groups")

	negCases := []struct {
		name      string
		clientID  string
		jwt       string
		grantType string
		wantCode  int
		wantErr   string
	}{
		{
			name:     "expired jwt",
			clientID: fi.ID,
			jwt:      oidcSrv.signES256(t, nil, expiredClaims),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "untrusted signing key",
			clientID: fi.ID,
			jwt:      oidcSrv.signES256(t, untrustedKey, validClaims()),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "wrong audience",
			clientID: fi.ID,
			jwt:      oidcSrv.signES256(t, nil, wrongAudClaims),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "wrong issuer",
			clientID: fi.ID,
			jwt:      oidcSrv.signES256(t, nil, wrongIssClaims),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "non-matching subject",
			clientID: fi.ID,
			jwt:      oidcSrv.signES256(t, nil, wrongSubClaims),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "non-matching custom claim rule",
			clientID: fi.ID,
			jwt:      oidcSrv.signES256(t, nil, wrongGroupClaims),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "missing custom claim",
			clientID: fi.ID,
			jwt:      oidcSrv.signES256(t, nil, missingGroupClaims),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "alg none rejected",
			clientID: fi.ID,
			jwt:      signUnsignedOrHS256(t, "none", validClaims()),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "alg HS256 rejected",
			clientID: fi.ID,
			jwt:      signUnsignedOrHS256(t, "HS256", validClaims()),
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_grant",
		},
		{
			name:     "unknown client_id",
			clientID: "000000000000",
			jwt:      esJWT,
			wantCode: http.StatusUnauthorized,
			wantErr:  "invalid_client",
		},
		{
			name:      "unsupported grant_type",
			clientID:  fi.ID,
			jwt:       esJWT,
			grantType: "client_credentials",
			wantCode:  http.StatusBadRequest,
			wantErr:   "unsupported_grant_type",
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{
				"client_id": {tc.clientID},
				"jwt":       {tc.jwt},
			}
			if tc.grantType != "" {
				form.Set("grant_type", tc.grantType)
			}

			code, _, body := exchangeFederatedToken(t, baseURL, form)
			assert.Equal(t, tc.wantCode, code)
			assert.Equal(t, tc.wantErr, body["error"])
		})
	}

	// An OAuth client ID (not a federated identity) is rejected at token-exchange.
	oauthClientID, _ := createClient(t, baseURL, admin, []string{"auth_keys"}, []string{"tag:vm"})
	st, _, m = exchangeFederatedToken(t, baseURL, url.Values{
		"client_id": {oauthClientID},
		"jwt":       {esJWT},
	})
	assert.Equal(t, http.StatusUnauthorized, st)
	assert.Equal(t, "invalid_client", m["error"])

	// Revoking the federated identity immediately invalidates both token-exchange
	// and previously minted access tokens.
	st, _ = apiReq(t, http.MethodDelete, keysURL+"/"+fi.ID, admin, nil)
	require.Equal(t, http.StatusOK, st)

	st, _, m = exchangeFederatedToken(t, baseURL, url.Values{
		"client_id": {fi.ID},
		"jwt":       {esJWT},
	})
	assert.Equal(t, http.StatusUnauthorized, st)
	assert.Equal(t, "invalid_client", m["error"])

	assert.Equal(t, http.StatusUnauthorized, createTaggedKey(t, baseURL, accessTok, []string{"tag:vm"}))
}
