package apiv2

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/rs/zerolog/log"
)

const (
	// grantTypeTokenExchange is the RFC 8693 OAuth 2.0 Token Exchange grant type.
	grantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

	oidcProviderCacheSize = 256
	oidcProviderCacheTTL  = 15 * time.Minute
	oidcDiscoveryTimeout  = 10 * time.Second
)

// supportedFederatedSigningAlgs restricts federated ID token verification to
// asymmetric JWS algorithms. Symmetric (HS*) and unsigned ("none") tokens are
// never accepted.
var supportedFederatedSigningAlgs = []string{
	oidc.RS256, oidc.RS384, oidc.RS512,
	oidc.ES256, oidc.ES384, oidc.ES512,
	oidc.PS256, oidc.PS384, oidc.PS512,
	oidc.EdDSA,
}

type oidcProviderCache struct {
	mu      sync.Mutex
	entries *expirable.LRU[string, *oidc.Provider]
	client  *http.Client
}

func newOIDCProviderCache(client *http.Client) *oidcProviderCache {
	if client == nil {
		client = &http.Client{Timeout: oidcDiscoveryTimeout}
	}

	return &oidcProviderCache{
		entries: expirable.NewLRU[string, *oidc.Provider](oidcProviderCacheSize, nil, oidcProviderCacheTTL),
		client:  client,
	}
}

func (c *oidcProviderCache) get(ctx context.Context, issuer string) (*oidc.Provider, error) {
	if p, ok := c.entries.Get(issuer); ok {
		return p, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if p, ok := c.entries.Get(issuer); ok {
		return p, nil
	}

	discoverCtx, cancel := context.WithTimeout(ctx, oidcDiscoveryTimeout)
	defer cancel()

	discoverCtx = oidc.ClientContext(discoverCtx, c.client)

	p, err := oidc.NewProvider(discoverCtx, issuer)
	if err != nil {
		return nil, err
	}

	c.entries.Add(issuer, p)

	return p, nil
}

// newFederatedExchangeHandler implements POST /api/v2/oauth/token-exchange,
// compatible with Tailscale's Workload Identity Federation exchange (used by
// `tailscale up --client-id=<id> --id-token=<jwt>` and the Tailscale API).
func newFederatedExchangeHandler(b Backend) http.HandlerFunc {
	providers := newOIDCProviderCache(b.HTTPClient)

	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxTokenRequestBytes)

		err := r.ParseForm()
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "could not parse request body")

			return
		}

		// Tailscale's identityfederation client uses golang.org/x/oauth2
		// Exchange(ctx, "", ...) which sends grant_type=authorization_code; direct
		// HTTP callers may omit grant_type or send the RFC 8693 grant type.
		switch gt := r.PostForm.Get("grant_type"); gt {
		case "", "authorization_code", grantTypeTokenExchange:
		default:
			writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type",
				"unsupported grant_type for federated token exchange")

			return
		}

		clientID := r.PostForm.Get("client_id")
		if clientID == "" {
			if user, _, ok := r.BasicAuth(); ok {
				clientID = user
			}
		}

		if clientID == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing client_id")

			return
		}

		rawJWT := r.PostForm.Get("jwt")
		if rawJWT == "" {
			rawJWT = r.PostForm.Get("subject_token")
		}

		if rawJWT == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing jwt")

			return
		}

		fi, err := b.State.GetFederatedIdentityByClientID(clientID)
		if err != nil || fi.Revoked != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")

			return
		}

		provider, err := providers.get(r.Context(), fi.Issuer)
		if err != nil {
			log.Warn().Err(err).Str("client_id", fi.ClientID).Str("issuer", fi.Issuer).
				Msg("oidc discovery failed during federated token exchange")
			writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "failed to verify identity token")

			return
		}

		verifyCtx, cancel := context.WithTimeout(r.Context(), oidcDiscoveryTimeout)
		defer cancel()

		verifyCtx = oidc.ClientContext(verifyCtx, providers.client)

		verifier := provider.VerifierContext(verifyCtx, &oidc.Config{
			ClientID:             fi.Audience,
			SupportedSigningAlgs: supportedFederatedSigningAlgs,
		})

		idToken, err := verifier.Verify(verifyCtx, rawJWT)
		if err != nil {
			log.Debug().Err(err).Str("client_id", fi.ClientID).
				Msg("federated identity token verification failed")
			writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "invalid identity token")

			return
		}

		if !matchWildcard(fi.Subject, idToken.Subject) {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "token subject does not match federated identity")

			return
		}

		if len(fi.CustomClaimRules) > 0 {
			var claims map[string]any

			err = idToken.Claims(&claims)
			if err != nil || !matchCustomClaimRules(fi.CustomClaimRules, claims) {
				writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "token claims do not match federated identity")

				return
			}
		}

		scopes, badScope, ok := narrowScopes(fi.Scopes, strings.Fields(r.PostForm.Get("scope")))
		if !ok {
			writeOAuthError(w, http.StatusBadRequest, "invalid_scope",
				"scope "+badScope+" is not granted to this federated identity")

			return
		}

		tags, badTag, ok := narrowTags(fi.Tags, fi.Scopes, strings.Fields(r.PostForm.Get("tags")))
		if !ok {
			writeOAuthError(w, http.StatusBadRequest, "invalid_target",
				"requested tags ["+badTag+"] are invalid or not permitted")

			return
		}

		expiry := time.Now().Add(accessTokenTTL)

		tokenStr, token, err := b.State.MintAccessToken(fi.ClientID, scopes, tags, &expiry)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not mint access token")

			return
		}

		resp := tokenResponse{
			AccessToken: tokenStr,
			TokenType:   "Bearer",
			ExpiresIn:   int(accessTokenTTL.Seconds()),
			Scope:       strings.Join(token.Scopes, " "),
		}

		granted := scope.Parse(token.Scopes)
		if tokenCanAssignTags(granted) {
			resp.Tags = strings.Join(token.Tags, " ")
		}

		writeJSON(w, http.StatusOK, resp)
	}
}

// matchWildcard reports whether s matches pattern where '*' matches zero or
// more arbitrary bytes. It runs in O(len(pattern) + len(s)) time with O(1)
// extra space so attacker-controlled inputs cannot trigger backtracking.
func matchWildcard(pattern, s string) bool {
	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0

	for si < len(s) {
		switch {
		case pi < len(pattern) && pattern[pi] == '*':
			starIdx = pi
			matchIdx = si
			pi++
		case pi < len(pattern) && pattern[pi] == s[si]:
			pi++
			si++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		default:
			return false
		}
	}

	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}

	return pi == len(pattern)
}

// matchCustomClaimRules reports whether every rule in rules is satisfied by
// claims.
func matchCustomClaimRules(rules map[string]string, claims map[string]any) bool {
	for name, pattern := range rules {
		val, ok := claims[name]
		if !ok || !matchClaimValue(pattern, val) {
			return false
		}
	}

	return true
}

// matchClaimValue matches a decoded JSON claim value against pattern. Scalar
// values (string, bool, number) are matched directly; JSON arrays match if any
// scalar element matches pattern (supporting multi-valued claims like groups).
func matchClaimValue(pattern string, val any) bool {
	switch v := val.(type) {
	case string:
		return matchWildcard(pattern, v)
	case bool:
		return matchWildcard(pattern, strconv.FormatBool(v))
	case float64:
		if math.Trunc(v) == v && v >= math.MinInt64 && v <= math.MaxInt64 {
			return matchWildcard(pattern, strconv.FormatInt(int64(v), 10))
		}

		return matchWildcard(pattern, strconv.FormatFloat(v, 'f', -1, 64))
	case []any:
		for _, elem := range v {
			// Only match scalar elements; do not recurse into nested arrays/objects.
			switch elem.(type) {
			case string, bool, float64:
				if matchClaimValue(pattern, elem) {
					return true
				}
			}
		}

		return false
	default:
		return false
	}
}
