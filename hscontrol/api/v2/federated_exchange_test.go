package apiv2

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMatchWildcard(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern string
		input   string
		want    bool
	}{
		{"", "", true},
		{"*", "", true},
		{"*", "anything", true},
		{"***", "anything", true},
		{"exact", "exact", true},
		{"exact", "exact2", false},
		{"exact", "exac", false},
		{"repo:org/app:*", "repo:org/app:ref:refs/heads/main", true},
		{"repo:org/app:*", "repo:org/other:ref:refs/heads/main", false},
		{"spiffe://sandboxes.example.com/org/org-1/sandbox/*", "spiffe://sandboxes.example.com/org/org-1/sandbox/env-42", true},
		{"spiffe://sandboxes.example.com/org/org-1/sandbox/*", "spiffe://sandboxes.example.com/org/org-2/sandbox/env-42", false},
		{"*suffix", "prefix-suffix", true},
		{"*suffix", "prefix-other", false},
		{"a*b*c", "axxxbyyyc", true},
		{"a*b*c", "abc", true},
		{"a*b*c", "axxxbyyy", false},
		// Adversarial backtracking case: must stay linear-time.
		{strings.Repeat("a*", 20) + "b", strings.Repeat("a", 100), false},
	}

	for _, tc := range cases {
		assert.Equalf(t, tc.want, matchWildcard(tc.pattern, tc.input),
			"matchWildcard(%q, %q)", tc.pattern, tc.input)
	}
}

func TestMatchCustomClaimRules(t *testing.T) {
	t.Parallel()

	claims := map[string]any{
		"repository":       "example/service",
		"repository_owner": "example",
		"job_workflow_ref": "example/service/.github/workflows/deploy.yml@refs/heads/main",
		"groups":           []any{"org-1:all", "org-1:tailnet-cw-vm"},
		"actor_id":         float64(12345),
		"email_verified":   true,
		"nested":           map[string]any{"k": "v"},
		"nested_array":     []any{map[string]any{"k": "v"}},
		"empty":            nil,
	}

	assert.True(t, matchCustomClaimRules(map[string]string{
		"repository":     "example/*",
		"groups":         "org-1:tailnet-*",
		"actor_id":       "12345",
		"email_verified": "true",
	}, claims))

	assert.False(t, matchCustomClaimRules(map[string]string{
		"groups": "org-2:*",
	}, claims), "non-matching array element must fail")

	assert.False(t, matchCustomClaimRules(map[string]string{
		"repository": "example/*",
		"missing":    "*",
	}, claims), "missing claim must fail")

	assert.False(t, matchCustomClaimRules(map[string]string{
		"nested": "*",
	}, claims), "object claim must not match")

	assert.False(t, matchCustomClaimRules(map[string]string{
		"nested_array": "*",
	}, claims), "array of objects must not match")

	assert.False(t, matchCustomClaimRules(map[string]string{
		"empty": "*",
	}, claims), "nil claim must not match")
}
