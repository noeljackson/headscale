package apiv2

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
)

func init() {
	registrations = append(registrations, registerKeys)
}

// defaultExpiry is the auth-key lifetime when the request omits expirySeconds,
// and the longest it may ask for: 90 days, as Tailscale.
const defaultExpiry = 90 * 24 * time.Hour

const (
	// keyTypeAuth is a machine auth key (Headscale pre-auth key); the default.
	keyTypeAuth = "auth"
	// keyTypeClient is an OAuth client (client-credentials). Multiplexed onto the
	// keys resource exactly as Tailscale does.
	keyTypeClient = "client"
	// keyTypeFederated is a Workload Identity Federation principal. Multiplexed
	// onto the keys resource exactly as Tailscale does.
	keyTypeFederated = "federated"
)

// KeyCapabilities maps a resource to the actions a key permits. Headscale
// populates only devices.create (auth keys); the named types (vs Tailscale's
// anonymous nesting) give Huma stable schema names.
type KeyCapabilities struct {
	_ struct{} `additionalProperties:"true"`

	Devices KeyDeviceCapabilities `json:"devices"`
}

type KeyDeviceCapabilities struct {
	_ struct{} `additionalProperties:"true"`

	Create KeyDeviceCreateCapabilities `json:"create"`
}

type KeyDeviceCreateCapabilities struct {
	_ struct{} `additionalProperties:"true"`

	Reusable      bool `json:"reusable"`
	Ephemeral     bool `json:"ephemeral"`
	Preauthorized bool `json:"preauthorized"`
	// Tags is not nullable:"false" nor required: the Tailscale clients send
	// "tags":null for an untagged key and SaaS takes it left out. The response
	// always emits [] via emptyIfNil.
	Tags []string `json:"tags" required:"false"`
}

// CreateKeyRequest is the POST body. It is multiplexed by keyType: "auth"
// (default) creates a machine auth key from Capabilities; "client" creates an
// OAuth client from the top-level Scopes and Tags; "federated" creates a
// Workload Identity Federation principal from Issuer, Subject, Audience,
// CustomClaimRules, Scopes, and Tags. expirySeconds is plain seconds (unlike
// the response, see Key).
type CreateKeyRequest struct {
	// Unknown properties are ignored, as Tailscale's API does.
	_ struct{} `additionalProperties:"true"`

	KeyType string `doc:"Key kind: \"auth\" (default), \"client\" (OAuth client), or \"federated\" (workload identity)." json:"keyType,omitempty"`
	// Capabilities is optional: an auth key carries device-create capabilities,
	// but OAuth clients and federated identities have none and the Tailscale
	// clients omit the field entirely, so it must not be required.
	Capabilities  *KeyCapabilities `json:"capabilities,omitempty"`
	ExpirySeconds int64            `doc:"Lifetime in seconds, 0 to 90 days; 0 or omitted means 90 days. Auth keys only." json:"expirySeconds,omitempty"`
	Description   string           `json:"description,omitempty"                                                         maxLength:"50"`
	// Scopes and Tags are top-level and apply to keyType "client" and "federated".
	// Auth-key tags live under Capabilities.Devices.Create.Tags.
	Scopes []string `doc:"OAuth scopes granted to the client or federated identity. keyType=client or keyType=federated only." json:"scopes,omitempty"`
	Tags   []string `doc:"Tags the client or federated identity may assign. keyType=client or keyType=federated only."         json:"tags,omitempty"`
	// Workload Identity Federation fields (keyType "federated" only).
	Issuer           string            `doc:"OIDC issuer URL. keyType=federated only."                                                        json:"issuer,omitempty"`
	Subject          string            `doc:"Subject glob pattern matched against the JWT sub claim. keyType=federated only."                 json:"subject,omitempty"`
	Audience         string            `doc:"Expected JWT aud claim; defaults to <server_url>/<id>. keyType=federated only."                  json:"audience,omitempty"`
	CustomClaimRules map[string]string `doc:"Map of JWT claim names to glob patterns that must all match. keyType=federated only."            json:"customClaimRules,omitempty"`
}

// Key is the Tailscale key response, shared by auth keys, OAuth clients, and
// federated identities. expirySeconds is emitted in seconds to match the
// Tailscale spec; the secret key is present only at creation.
type Key struct {
	ID               string            `json:"id"`
	KeyType          string            `json:"keyType"`
	Key              string            `json:"key,omitempty"`
	Description      string            `json:"description,omitempty"`
	ExpirySeconds    int64             `json:"expirySeconds,omitempty"`
	Created          time.Time         `json:"created"`
	Updated          *time.Time        `json:"updated,omitempty"`
	Expires          *time.Time        `json:"expires,omitempty"`
	Revoked          *time.Time        `json:"revoked,omitempty"`
	Invalid          bool              `json:"invalid"`
	Capabilities     KeyCapabilities   `json:"capabilities"`
	Scopes           []string          `json:"scopes,omitempty"`
	Tags             []string          `json:"tags,omitempty"`
	UserID           string            `json:"userId,omitempty"`
	Audience         string            `json:"audience,omitempty"`
	Issuer           string            `json:"issuer,omitempty"`
	Subject          string            `json:"subject,omitempty"`
	CustomClaimRules map[string]string `json:"customClaimRules,omitempty"`
}

type (
	createKeyInput struct {
		Tailnet string `doc:"Tailnet; must be \"-\" (the single Headscale tailnet)." path:"tailnet"`
		Body    CreateKeyRequest
	}

	listKeysInput struct {
		Tailnet string `path:"tailnet"`
		All     bool   `doc:"Without it, a token sees only the auth keys tokens made, and an admin API key sees no OAuth clients." query:"all"`
	}

	keyByIDInput struct {
		Tailnet string `path:"tailnet"`
		KeyID   string `path:"keyId"`
	}

	updateKeyInput struct {
		Tailnet string `path:"tailnet"`
		KeyID   string `path:"keyId"`
		Body    CreateKeyRequest
	}

	keyOutput struct {
		Body Key
	}

	listKeysOutput struct {
		Body struct {
			Keys []Key `json:"keys" nullable:"false"`
		}
	}

	deleteKeyOutput struct {
		Body struct{}
	}
)

// The keys resource is multiplexed by keyType (auth key vs OAuth client), so the
// scope an operation requires depends on the request rather than being fixed.
// requireScope (which the middleware enforces statically) is therefore omitted
// here; each handler authorizes via requireKeyScope once the kind is known.
func registerKeys(api huma.API, b Backend) {
	keysTags := []string{"Keys", "Tailscale compat"}

	huma.Register(api, huma.Operation{
		OperationID:  "createKey",
		Method:       http.MethodPost,
		Path:         "/api/v2/tailnet/{tailnet}/keys",
		Summary:      "Create an auth key, OAuth client, or federated identity",
		Description:  "Requires the `auth_keys` scope for an auth key, or `oauth_keys` for an OAuth client or federated identity (an admin API key is all-access).",
		Tags:         keysTags,
		Security:     security,
		Middlewares:  huma.Middlewares{requireCreateKeyScope(api)},
		MaxBodyBytes: maxBodyBytes,
		Errors: []int{
			http.StatusBadRequest,
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
		},
	}, func(ctx context.Context, in *createKeyInput) (*keyOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		switch in.Body.KeyType {
		case keyTypeClient:
			return createOAuthClient(ctx, b, in.Body)
		case keyTypeFederated:
			return createFederatedIdentity(ctx, b, in.Body)
		case "", keyTypeAuth:
			return createAuthKey(ctx, b, in.Body)
		default:
			return nil, huma.Error400BadRequest(
				"invalid key type, " + strconv.Quote(in.Body.KeyType) + " is not supported",
			)
		}
	})

	huma.Register(api, huma.Operation{
		OperationID: "listKeys",
		Method:      http.MethodGet,
		Path:        "/api/v2/tailnet/{tailnet}/keys",
		Summary:     "List auth keys and OAuth clients",
		Description: "A token sees the kinds it can read: `auth_keys:read` for auth keys, `oauth_keys:read` for OAuth clients. An admin API key sees every auth key, and OAuth clients only with `all=true`.",
		Tags:        keysTags,
		Security:    security,
		Errors: []int{
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
		},
	}, func(ctx context.Context, in *listKeysInput) (*listKeysOutput, error) {
		return listKeys(ctx, b, in)
	})

	huma.Register(api, huma.Operation{
		OperationID: "getKey",
		Method:      http.MethodGet,
		Path:        "/api/v2/tailnet/{tailnet}/keys/{keyId}",
		Summary:     "Get an auth key or OAuth client",
		Description: "Requires `auth_keys:read` for an auth key, or `oauth_keys:read` for an OAuth client (an admin API key is all-access).",
		Tags:        keysTags,
		Security:    security,
		Errors: []int{
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
		},
	}, func(ctx context.Context, in *keyByIDInput) (*keyOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		// An OAuth client or federated identity id is a hex string distinct from a
		// numeric auth-key id, so a lookup that hits is authoritative; otherwise
		// fall through to the auth-key path. The lookup is gated on the caller
		// actually holding oauth_keys:read so a token without it cannot tell a
		// real client id (403) from an unknown key (404) — i.e. no existence oracle.
		if requireKeyScope(ctx, scope.OAuthKeysRead) == nil {
			client, err := b.State.GetOAuthClientByClientID(in.KeyID)
			if err == nil {
				return &keyOutput{Body: oauthClientToKey(client, "")}, nil
			}

			fi, err := b.State.GetFederatedIdentityByClientID(in.KeyID)
			if err == nil {
				return &keyOutput{Body: federatedIdentityToKey(fi)}, nil
			}
		}

		err = requireKeyScope(ctx, scope.AuthKeysRead)
		if err != nil {
			return nil, err
		}

		key, err := findKeyByID(b, in.KeyID)
		if err != nil {
			return nil, err
		}

		return &keyOutput{Body: keyFromStored(key)}, nil
	})

	huma.Register(api, requireScope(huma.Operation{
		OperationID:  "updateKey",
		Method:       http.MethodPut,
		Path:         "/api/v2/tailnet/{tailnet}/keys/{keyId}",
		Summary:      "Update a federated identity",
		Description:  "Replaces the configuration of an existing federated identity (`keyType: \"federated\"`).",
		Tags:         keysTags,
		Security:     security,
		MaxBodyBytes: maxBodyBytes,
		Errors: []int{
			http.StatusBadRequest,
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
		},
	}, scope.OAuthKeys), func(ctx context.Context, in *updateKeyInput) (*keyOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		if in.Body.KeyType != "" && in.Body.KeyType != keyTypeFederated {
			return nil, huma.Error400BadRequest(
				"only keyType \"federated\" can be updated",
			)
		}

		return setFederatedIdentity(ctx, b, in.KeyID, in.Body)
	})

	huma.Register(api, huma.Operation{
		OperationID:   "deleteKey",
		Method:        http.MethodDelete,
		Path:          "/api/v2/tailnet/{tailnet}/keys/{keyId}",
		Summary:       "Delete an auth key, OAuth client, or federated identity",
		Description:   "Requires the `auth_keys` scope for an auth key, or `oauth_keys` for an OAuth client or federated identity (an admin API key is all-access).",
		Tags:          keysTags,
		Security:      security,
		DefaultStatus: http.StatusOK,
		Errors: []int{
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
		},
	}, func(ctx context.Context, in *keyByIDInput) (*deleteKeyOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		// Gated on oauth_keys:read for the same no-existence-oracle reason as
		// getKey; a reader that may not write is then refused (probe-U U5k).
		if requireKeyScope(ctx, scope.OAuthKeysRead) == nil {
			_, err = b.State.GetOAuthClientByClientID(in.KeyID)
			if err == nil {
				err = requireKeyScope(ctx, scope.OAuthKeys)
				if err != nil {
					return nil, err
				}

				err = b.State.RevokeOAuthClient(in.KeyID)
				if err != nil {
					return nil, mapError("deleting oauth client", err)
				}

				return &deleteKeyOutput{}, nil
			}

			_, err = b.State.GetFederatedIdentityByClientID(in.KeyID)
			if err == nil {
				err = requireKeyScope(ctx, scope.OAuthKeys)
				if err != nil {
					return nil, err
				}

				err = b.State.RevokeFederatedIdentity(in.KeyID)
				if err != nil {
					return nil, mapError("deleting federated identity", err)
				}

				return &deleteKeyOutput{}, nil
			}
		}

		err = requireKeyScope(ctx, scope.AuthKeys)
		if err != nil {
			return nil, err
		}

		id, err := parseID(in.KeyID, "auth key")
		if err != nil {
			return nil, err
		}

		// Tailscale's DELETE revokes the key but keeps it retrievable (invalid)
		// rather than destroying it; the collector reaps it after the retention
		// window.
		err = b.State.RevokePreAuthKey(id)
		if err != nil {
			return nil, mapError("revoking auth key", err)
		}

		return &deleteKeyOutput{}, nil
	})
}

func listKeys(ctx context.Context, b Backend, in *listKeysInput) (*listKeysOutput, error) {
	err := requireDefaultTailnet(in.Tailnet)
	if err != nil {
		return nil, err
	}

	scopes, isOAuth := principalScopes(ctx)
	readAuth := !isOAuth || scope.Grants(scope.Parse(scopes), scope.AuthKeysRead)
	readClients := !isOAuth || scope.Grants(scope.Parse(scopes), scope.OAuthKeysRead)

	// As Tailscale (probe-U U5m): a token that can read no kind of key.
	if !readAuth && !readClients {
		return nil, huma.Error403Forbidden(errNotEnoughPermissions)
	}

	out := &listKeysOutput{}
	out.Body.Keys = []Key{}

	// A token sees the key kinds it has read scope for; an admin key sees all.
	if readAuth {
		keys, err := b.State.ListPreAuthKeys()
		if err != nil {
			return nil, huma.Error500InternalServerError("listing auth keys", err)
		}

		now := time.Now()

		// As Tailscale lists them: never an invalid key, and to a token
		// without all=true only the keys tokens made.
		for i := range keys {
			if !keyVisibleInList(&keys[i], now, isOAuth, in.All) {
				continue
			}

			out.Body.Keys = append(out.Body.Keys, keyFromStored(&keys[i]))
		}
	}

	// As Tailscale (probe-T H5, H7b; probe-U U6): an admin key lists clients
	// only with all=true, a token whenever it may read them, and a revoked
	// client never.
	if readClients && (isOAuth || in.All) {
		clients, err := b.State.ListOAuthClients()
		if err != nil {
			return nil, huma.Error500InternalServerError("listing oauth clients", err)
		}

		for i := range clients {
			if clients[i].Revoked != nil {
				continue
			}

			out.Body.Keys = append(out.Body.Keys, oauthClientToKey(&clients[i], ""))
		}

		identities, err := b.State.ListFederatedIdentities()
		if err != nil {
			return nil, huma.Error500InternalServerError("listing federated identities", err)
		}

		for i := range identities {
			if identities[i].Revoked != nil {
				continue
			}

			out.Body.Keys = append(out.Body.Keys, federatedIdentityToKey(&identities[i]))
		}
	}

	return out, nil
}

func keyVisibleInList(key *types.PreAuthKey, now time.Time, isOAuth, all bool) bool {
	if key.ValidAt(now) != nil {
		return false
	}

	return !isOAuth || all || key.CreatedByToken
}

// requireKeyScope authorizes a keys operation for an OAuth access token. An admin
// API key carries no OAuth scopes and is all-access, so it always passes.
func requireKeyScope(ctx context.Context, need scope.Scope) error {
	scopes, isOAuth := principalScopes(ctx)
	if !isOAuth {
		return nil
	}

	if !scope.Grants(scope.Parse(scopes), need) {
		return scopeRefusal(scope.Parse(scopes), need)
	}

	return nil
}

// requireCreateKeyScope refuses, before huma reads the body, a token that may
// create neither kind of key; the handler then checks the kind it got.
func requireCreateKeyScope(api huma.API) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		if requireKeyScope(ctx.Context(), scope.AuthKeys) != nil &&
			requireKeyScope(ctx.Context(), scope.OAuthKeys) != nil {
			status, message := http.StatusNotFound, "not found"
			if requireKeyScope(ctx.Context(), scope.AuthKeysRead) == nil ||
				requireKeyScope(ctx.Context(), scope.OAuthKeysRead) == nil {
				status, message = http.StatusForbidden, errNotEnoughPermissions
			}

			_ = huma.WriteErr(api, ctx, status, message)

			return
		}

		next(ctx)
	}
}

// createAuthKey creates a machine auth key (pre-auth key). Ownership: tags -> a
// tagged key; no tags -> owned by the API key's user. An OAuth access token must
// mint tagged keys, and each tag must be within the token's grant.
func createAuthKey(ctx context.Context, b Backend, body CreateKeyRequest) (*keyOutput, error) {
	err := requireKeyScope(ctx, scope.AuthKeys)
	if err != nil {
		return nil, err
	}

	switch {
	case body.ExpirySeconds < 0:
		return nil, huma.Error400BadRequest("expirySeconds must be greater than or equal to 0")
	case body.ExpirySeconds > int64(defaultExpiry/time.Second):
		return nil, huma.Error400BadRequest("expirySeconds must be less than or equal to " +
			strconv.FormatInt(int64(defaultExpiry/time.Second), 10))
	}

	var create KeyDeviceCreateCapabilities
	if body.Capabilities != nil {
		create = body.Capabilities.Devices.Create
	}

	tokenTags, isOAuth := principalTags(ctx)

	var userID *types.UserID

	// checkTags reads the policy; it runs under the lock of every policy
	// write, so the key is stored under the policy that allowed it.
	checkTags := func(state.TagPolicy) error { return nil }

	switch {
	case len(create.Tags) > 0:
		// Every tag must be defined in policy, also for an admin key (probe-A
		// A1). A key minted by an OAuth token may only carry tags within the
		// token's grant (held directly, or owned by a held tag), matching
		// SetNodeTags. An admin key records its user as the key's creator.
		checkTags = func(pol state.TagPolicy) error {
			err := undefinedTagsRefused(pol, create.Tags)
			if err != nil {
				return err
			}

			if isOAuth {
				if refused := unownedTags(pol, create.Tags, tokenTags); len(refused) > 0 {
					return tagsRefused("", refused)
				}
			}

			return nil
		}

		if !isOAuth {
			if uid, ok := ownerUser(ctx); ok {
				userID = &uid
			}
		}

	case isOAuth:
		// OAuth-minted keys are tailnet/tag-owned; an untagged (user-owned) key
		// cannot be created from a token (probe-U U2d, U2e).
		return nil, huma.Error400BadRequest("tailnet-owned auth key must have tags set")

	default:
		uid, ok := ownerUser(ctx)
		if !ok {
			return nil, huma.Error400BadRequest(
				"an auth key without tags must be created with a user-owned API key",
			)
		}

		userID = &uid
	}

	expiration := time.Now().Add(expiryDuration(body.ExpirySeconds))

	k := db.NewPreAuthKey{
		User:        userID,
		Tags:        create.Tags,
		Reusable:    create.Reusable,
		Ephemeral:   create.Ephemeral,
		Expiration:  &expiration,
		Description: body.Description,
		ByToken:     isOAuth,
	}

	// The maker, for /api/headscale/v0's createdBy; no answer here shows it.
	if uid, ok := ownerUser(ctx); ok && !isOAuth {
		k.CreatedBy = &uid
	}

	var refused error

	_, pak, err := b.State.CreateAuthKeyIf(k, func(pol state.TagPolicy) error {
		refused = checkTags(pol)

		return refused
	})

	switch {
	case refused != nil:
		return nil, refused
	case err != nil:
		return nil, mapError("creating auth key", err)
	}

	return &keyOutput{Body: keyFromNew(pak, body)}, nil
}

// validateOAuthPrincipalRequest enforces the shared scope and tag rules for
// OAuth clients and federated identities.
func validateOAuthPrincipalRequest(ctx context.Context, scopes, tags []string) error {
	err := requireKeyScope(ctx, scope.OAuthKeys)
	if err != nil {
		return err
	}

	if len(scopes) == 0 {
		return huma.Error400BadRequest("an OAuth client must declare at least one scope")
	}

	// Tailscale: tags are mandatory when the scopes include devices:core or
	// auth_keys, because such a principal mints tagged, tailnet-owned credentials.
	if scope.RequiresTags(scope.Parse(scopes)) && len(tags) == 0 {
		return huma.Error400BadRequest(
			"tags are required when scopes include devices:core or auth_keys",
		)
	}

	// A principal created or updated by an OAuth token may not be granted a
	// scope the token lacks, or an oauth_keys token could mint an all-access
	// principal and escalate.
	if tokenScopes, isOAuth := principalScopes(ctx); isOAuth {
		var refused []string

		for _, s := range scopes {
			if !scope.Grants(scope.Parse(tokenScopes), scope.Scope(s)) {
				refused = append(refused, s)
			}
		}

		if len(refused) > 0 {
			return huma.Error403Forbidden(fmt.Sprintf("actor cannot set scopes: %v", refused))
		}
	}

	return nil
}

func checkOAuthPrincipalTags(ctx context.Context, tags []string) func(state.TagPolicy) error {
	return func(pol state.TagPolicy) error {
		err := undefinedTagsRefused(pol, tags)
		if err != nil {
			return err
		}

		// A tagged token may still create an untagged "all" principal, whose
		// tokens then take any tag: Tailscale allows it (probe-U U1a,
		// U1h-U1j).
		if tokenTags, isOAuth := principalTags(ctx); isOAuth {
			if unowned := unownedTags(pol, tags, tokenTags); len(unowned) > 0 {
				return tagsRefused("", unowned)
			}
		}

		return nil
	}
}

// createOAuthClient creates an OAuth client (keyType:"client"). The client secret
// is returned once, here.
func createOAuthClient(ctx context.Context, b Backend, body CreateKeyRequest) (*keyOutput, error) {
	err := validateOAuthPrincipalRequest(ctx, body.Scopes, body.Tags)
	if err != nil {
		return nil, err
	}

	c := db.NewOAuthClient{Scopes: body.Scopes, Tags: body.Tags, Description: body.Description}

	if uid, ok := ownerUser(ctx); ok {
		c.CreatedBy = &uid
	}

	// The tag checks read the policy; they run under the lock of every
	// policy write, so the client is stored under the policy that allowed it.
	var refused error

	tagCheck := checkOAuthPrincipalTags(ctx, body.Tags)

	stored, secret, err := b.State.CreateOAuthClientIf(c, func(pol state.TagPolicy) error {
		refused = tagCheck(pol)

		return refused
	})

	switch {
	case refused != nil:
		return nil, refused
	case err != nil:
		return nil, mapError("creating oauth client", err)
	}

	return &keyOutput{Body: oauthClientToKey(db.OAuthClientFromCredential(stored), secret)}, nil
}

// createFederatedIdentity creates a Workload Identity Federation principal
// (keyType:"federated"). Federated identities hold no static secret.
func createFederatedIdentity(ctx context.Context, b Backend, body CreateKeyRequest) (*keyOutput, error) {
	err := validateOAuthPrincipalRequest(ctx, body.Scopes, body.Tags)
	if err != nil {
		return nil, err
	}

	var audienceBase string
	if b.Cfg != nil {
		audienceBase = b.Cfg.ServerURL
	}

	c := db.NewFederatedIdentity{
		Issuer:           body.Issuer,
		Subject:          body.Subject,
		Audience:         body.Audience,
		AudienceBase:     audienceBase,
		CustomClaimRules: body.CustomClaimRules,
		Scopes:           body.Scopes,
		Tags:             body.Tags,
		Description:      body.Description,
	}

	if uid, ok := ownerUser(ctx); ok {
		c.CreatedBy = &uid
	}

	var refused error

	tagCheck := checkOAuthPrincipalTags(ctx, body.Tags)

	stored, err := b.State.CreateFederatedIdentityIf(c, func(pol state.TagPolicy) error {
		refused = tagCheck(pol)

		return refused
	})

	switch {
	case refused != nil:
		return nil, refused
	case err != nil:
		return nil, mapError("creating federated identity", err)
	}

	return &keyOutput{Body: federatedIdentityToKey(stored)}, nil
}

// setFederatedIdentity replaces the configuration of an existing federated
// identity (PUT /api/v2/tailnet/{tailnet}/keys/{keyId}).
func setFederatedIdentity(ctx context.Context, b Backend, clientID string, body CreateKeyRequest) (*keyOutput, error) {
	err := validateOAuthPrincipalRequest(ctx, body.Scopes, body.Tags)
	if err != nil {
		return nil, err
	}

	var audienceBase string
	if b.Cfg != nil {
		audienceBase = b.Cfg.ServerURL
	}

	u := db.UpdateFederatedIdentity{
		ClientID:         clientID,
		Issuer:           body.Issuer,
		Subject:          body.Subject,
		Audience:         body.Audience,
		AudienceBase:     audienceBase,
		CustomClaimRules: body.CustomClaimRules,
		Scopes:           body.Scopes,
		Tags:             body.Tags,
		Description:      body.Description,
	}

	var refused error

	tagCheck := checkOAuthPrincipalTags(ctx, body.Tags)

	updated, err := b.State.UpdateFederatedIdentityIf(u, func(pol state.TagPolicy) error {
		refused = tagCheck(pol)

		return refused
	})

	switch {
	case refused != nil:
		return nil, refused
	case err != nil:
		return nil, mapError("updating federated identity", err)
	}

	return &keyOutput{Body: federatedIdentityToKey(updated)}, nil
}

// findKeyByID looks up a stored pre-auth key by its (stringified) id with a
// direct by-id query; an unknown id surfaces as gorm.ErrRecordNotFound, which
// mapError turns into a 404.
func findKeyByID(b Backend, rawID string) (*types.PreAuthKey, error) {
	id, err := parseID(rawID, "auth key")
	if err != nil {
		return nil, err
	}

	pak, err := b.State.GetPreAuthKeyByID(id)
	if err != nil {
		return nil, mapError("looking up auth key", err)
	}

	return pak, nil
}

// keyFromNew builds the create response from the freshly created key. The
// plaintext secret is returned only here. preauthorized is reported true to
// match keyFromStored: Headscale always authorizes pre-auth-key nodes, so the
// create and read paths must agree or the Terraform provider sees a diff.
func keyFromNew(pak *types.PreAuthKeyNew, req CreateKeyRequest) Key {
	var create KeyDeviceCreateCapabilities
	if req.Capabilities != nil {
		create = req.Capabilities.Devices.Create
	}

	key := Key{
		ID:          pak.StringID(),
		KeyType:     keyTypeAuth,
		Key:         pak.Key,
		Description: req.Description,
		Created:     timeOrZero(pak.CreatedAt),
		Capabilities: capabilities(
			create.Reusable,
			create.Ephemeral,
			true,
			pak.Tags,
		),
		Tags: pak.Tags,
	}

	if pak.Expiration != nil {
		key.Expires = pak.Expiration
		key.ExpirySeconds = expirySeconds(pak.CreatedAt, pak.Expiration)
	}

	// A user-owned key reports its owner, a tagged key its creator.
	if pak.User != nil {
		key.UserID = pak.User.StringID()
	}

	return key
}

// keyFromStored builds the get/list response from a stored key. The secret is
// never returned here. preauthorized is reported true: Headscale has no separate
// device-approval step, so every pre-auth key authorizes its nodes. Reporting it
// stably keeps the Terraform provider from seeing a forced-replacement diff.
func keyFromStored(pak *types.PreAuthKey) Key {
	key := Key{
		ID:           pak.StringID(),
		KeyType:      keyTypeAuth,
		Description:  pak.Description,
		Created:      timeOrZero(pak.CreatedAt),
		Invalid:      pak.Validate() != nil,
		Capabilities: capabilities(pak.Reusable, pak.Ephemeral, true, pak.Tags),
		Tags:         pak.Tags,
	}

	if pak.Expiration != nil {
		key.Expires = pak.Expiration
		key.ExpirySeconds = expirySeconds(pak.CreatedAt, pak.Expiration)
	}

	if pak.Revoked != nil {
		key.Revoked = pak.Revoked
	}

	if pak.User != nil {
		key.UserID = pak.User.StringID()
	}

	return key
}

// oauthClientToKey builds the keys response for an OAuth client. secret is the
// plaintext client secret, set only on the create response and empty on get/list
// (the secret is never re-exposed).
func oauthClientToKey(client *types.OAuthClient, secret string) Key {
	key := Key{
		ID:          client.ClientID,
		KeyType:     keyTypeClient,
		Key:         secret,
		Description: client.Description,
		Created:     timeOrZero(client.CreatedAt),
		Scopes:      emptyIfNil(client.Scopes),
		Tags:        emptyIfNil(client.Tags),
	}

	if client.Revoked != nil {
		key.Revoked = client.Revoked
		key.Invalid = true
	}

	if client.UserID != nil {
		key.UserID = strconv.FormatUint(uint64(*client.UserID), util.Base10)
	}

	return key
}

// federatedIdentityToKey builds the keys response for a Workload Identity
// Federation principal. Federated identities have no static secret, so Key is
// always empty.
func federatedIdentityToKey(fi *types.FederatedIdentity) Key {
	key := Key{
		ID:               fi.ClientID,
		KeyType:          keyTypeFederated,
		Description:      fi.Description,
		Created:          timeOrZero(fi.CreatedAt),
		Updated:          fi.UpdatedAt,
		Scopes:           emptyIfNil(fi.Scopes),
		Tags:             emptyIfNil(fi.Tags),
		Audience:         fi.Audience,
		Issuer:           fi.Issuer,
		Subject:          fi.Subject,
		CustomClaimRules: fi.CustomClaimRules,
	}

	if fi.Revoked != nil {
		key.Revoked = fi.Revoked
		key.Invalid = true
	}

	if fi.UserID != nil {
		key.UserID = strconv.FormatUint(uint64(*fi.UserID), util.Base10)
	}

	return key
}

func capabilities(
	reusable, ephemeral, preauthorized bool,
	tags []string,
) KeyCapabilities {
	return KeyCapabilities{
		Devices: KeyDeviceCapabilities{Create: KeyDeviceCreateCapabilities{
			Reusable:      reusable,
			Ephemeral:     ephemeral,
			Preauthorized: preauthorized,
			Tags:          emptyIfNil(tags),
		}},
	}
}

func expiryDuration(seconds int64) time.Duration {
	if seconds <= 0 {
		return defaultExpiry
	}

	return time.Duration(seconds) * time.Second
}
