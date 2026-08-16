package witbundle_test

import (
	"crypto"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/spiffe/go-spiffe/lite/exp/bundle/witbundle"
	"github.com/spiffe/go-spiffe/lite/internal/test"
	"github.com/spiffe/go-spiffe/lite/internal/test/errstrings"
	"github.com/spiffe/go-spiffe/lite/spiffeid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	td  = spiffeid.RequireTrustDomainFromString("example.org")
	td2 = spiffeid.RequireTrustDomainFromString("other.org")
)

func TestNew(t *testing.T) {
	b := witbundle.New(td)
	assert.Equal(t, td, b.TrustDomain())
	assert.Empty(t, b.WITAuthorities())
}

func TestFromWITAuthorities(t *testing.T) {
	key := test.NewEC256Key(t)
	input := map[string]crypto.PublicKey{"key-1": key.Public()}

	b := witbundle.FromWITAuthorities(td, input)
	assert.Equal(t, td, b.TrustDomain())
	assert.Equal(t, input, b.WITAuthorities())

	// Mutating the input map must not affect the bundle.
	input["key-2"] = key.Public()
	assert.Len(t, b.WITAuthorities(), 1)
}

func TestWITAuthority(t *testing.T) {
	key1 := test.NewEC256Key(t)
	key2 := test.NewEC256Key(t)

	t.Run("add and find", func(t *testing.T) {
		b := witbundle.New(td)
		require.NoError(t, b.AddWITAuthority("key-1", key1.Public()))
		got, ok := b.FindWITAuthority("key-1")
		require.True(t, ok)
		assert.Equal(t, key1.Public(), got)
	})

	t.Run("add replaces existing", func(t *testing.T) {
		b := witbundle.New(td)
		require.NoError(t, b.AddWITAuthority("key-1", key1.Public()))
		require.NoError(t, b.AddWITAuthority("key-1", key2.Public()))
		got, ok := b.FindWITAuthority("key-1")
		require.True(t, ok)
		assert.Equal(t, key2.Public(), got)
	})

	t.Run("add rejects empty key ID", func(t *testing.T) {
		b := witbundle.New(td)
		require.EqualError(t, b.AddWITAuthority("", key1.Public()), "witbundle: keyID cannot be empty")
	})

	t.Run("find returns false for unknown key ID", func(t *testing.T) {
		b := witbundle.New(td)
		got, ok := b.FindWITAuthority("missing")
		assert.False(t, ok)
		assert.Nil(t, got)
	})

	t.Run("has", func(t *testing.T) {
		b := witbundle.New(td)
		require.NoError(t, b.AddWITAuthority("key-1", key1.Public()))
		assert.True(t, b.HasWITAuthority("key-1"))
		assert.False(t, b.HasWITAuthority("missing"))
	})

	t.Run("remove", func(t *testing.T) {
		b := witbundle.New(td)
		require.NoError(t, b.AddWITAuthority("key-1", key1.Public()))
		require.NoError(t, b.AddWITAuthority("key-2", key2.Public()))

		// Removing an unknown key ID is a no-op.
		b.RemoveWITAuthority("missing")
		assert.Len(t, b.WITAuthorities(), 2)

		b.RemoveWITAuthority("key-2")
		assert.Len(t, b.WITAuthorities(), 1)
		assert.True(t, b.HasWITAuthority("key-1"))
	})

	t.Run("set replaces existing authorities", func(t *testing.T) {
		b := witbundle.New(td)
		require.NoError(t, b.AddWITAuthority("key-1", key1.Public()))

		input := map[string]crypto.PublicKey{"key-2": key2.Public()}
		b.SetWITAuthorities(input)
		assert.Equal(t, input, b.WITAuthorities())

		// Mutating the input map must not affect the bundle.
		input["key-3"] = key1.Public()
		assert.Len(t, b.WITAuthorities(), 1)
	})
}

func TestEmpty(t *testing.T) {
	b := witbundle.New(td)
	assert.True(t, b.Empty())

	key := test.NewEC256Key(t)
	require.NoError(t, b.AddWITAuthority("key-1", key.Public()))
	assert.False(t, b.Empty())
}

func TestWITAuthorities_DefensiveCopy(t *testing.T) {
	key := test.NewEC256Key(t)
	b := witbundle.New(td)
	require.NoError(t, b.AddWITAuthority("key-1", key.Public()))

	// Mutating the returned map must not affect the bundle.
	m := b.WITAuthorities()
	m["key-2"] = key.Public()
	assert.Len(t, b.WITAuthorities(), 1)
}

func TestMarshal(t *testing.T) {
	t.Run("sets use field on every key", func(t *testing.T) {
		key1 := test.NewEC256Key(t)
		key2 := test.NewEC256Key(t)
		b := witbundle.New(td)
		require.NoError(t, b.AddWITAuthority("key-1", key1.Public()))
		require.NoError(t, b.AddWITAuthority("key-2", key2.Public()))

		data, err := b.Marshal()
		require.NoError(t, err)

		var jwks jose.JSONWebKeySet
		require.NoError(t, json.Unmarshal(data, &jwks))
		require.Len(t, jwks.Keys, 2)

		wantKeys := map[string]crypto.PublicKey{
			"key-1": key1.Public(),
			"key-2": key2.Public(),
		}
		var kids []string
		for _, k := range jwks.Keys {
			assert.Equal(t, "wit-svid", k.Use, "key %q missing expected use field", k.KeyID)
			assert.Equal(t, wantKeys[k.KeyID], k.Key, "key material mismatch for %q", k.KeyID)
			kids = append(kids, k.KeyID)
		}
		assert.ElementsMatch(t, []string{"key-1", "key-2"}, kids)
	})

	t.Run("is deterministic", func(t *testing.T) {
		b := witbundle.New(td)
		var wantKeyIDs []string
		for i := range 10 {
			keyID := fmt.Sprintf("key-%d", i)
			require.NoError(t, b.AddWITAuthority(keyID, test.NewEC256Key(t).Public()))
			wantKeyIDs = append(wantKeyIDs, keyID)
		}

		first, err := b.Marshal()
		require.NoError(t, err)
		for range 10 {
			next, err := b.Marshal()
			require.NoError(t, err)
			require.Equal(t, string(first), string(next))
		}

		var jwks jose.JSONWebKeySet
		require.NoError(t, json.Unmarshal(first, &jwks))
		var keyIDs []string
		for _, k := range jwks.Keys {
			keyIDs = append(keyIDs, k.KeyID)
		}
		assert.Equal(t, wantKeyIDs, keyIDs)
	})

	t.Run("empty bundle produces empty keys array", func(t *testing.T) {
		b := witbundle.New(td)
		data, err := b.Marshal()
		require.NoError(t, err)

		var doc map[string]any
		require.NoError(t, json.Unmarshal(data, &doc))
		keys, ok := doc["keys"].([]any)
		require.True(t, ok, "expected 'keys' to be a JSON array, not null")
		assert.Empty(t, keys)
	})
}

func TestParse(t *testing.T) {
	t.Run("round-trips with Marshal", func(t *testing.T) {
		key1 := test.NewEC256Key(t)
		key2 := test.NewEC256Key(t)
		original := witbundle.New(td)
		require.NoError(t, original.AddWITAuthority("key-1", key1.Public()))
		require.NoError(t, original.AddWITAuthority("key-2", key2.Public()))

		data, err := original.Marshal()
		require.NoError(t, err)

		parsed, err := witbundle.Parse(td, data)
		require.NoError(t, err)
		assert.Equal(t, td, parsed.TrustDomain())
		assert.Equal(t, original.WITAuthorities(), parsed.WITAuthorities())
	})

	t.Run("invalid JSON", func(t *testing.T) {
		_, err := witbundle.Parse(td, []byte("not json"))
		require.ErrorContains(t, err, "witbundle: unable to parse JWKS")
	})

	t.Run("key with empty kid", func(t *testing.T) {
		// A JWKS entry with no kid triggers AddWITAuthority("", …) → error.
		jwks := jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{{Key: test.NewEC256Key(t).Public()}},
		}
		data, err := json.Marshal(jwks)
		require.NoError(t, err)
		_, err = witbundle.Parse(td, data)
		require.ErrorContains(t, err, "witbundle: error adding authority")
	})
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name          string
		path          string
		expectedCount int
		expectedErr   string
	}{
		{
			name:          "valid with one key",
			path:          "testdata/jwks_valid_1.json",
			expectedCount: 1,
		},
		{
			name:          "valid with two keys",
			path:          "testdata/jwks_valid_2.json",
			expectedCount: 2,
		},
		{
			name:          "unknown key type is ignored",
			path:          "testdata/jwks_unknown_kty.json",
			expectedCount: 1,
		},
		{
			name:        "non existent file",
			path:        "testdata/does-not-exist.json",
			expectedErr: "witbundle: unable to read WIT bundle: open testdata/does-not-exist.json: " + errstrings.FileNotFound,
		},
		{
			name:        "missing kid",
			path:        "testdata/jwks_missing_kid.json",
			expectedErr: "witbundle: error adding authority 1 of JWKS: keyID cannot be empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := witbundle.Load(td, tt.path)
			if tt.expectedErr != "" {
				require.EqualError(t, err, tt.expectedErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, td, b.TrustDomain())
			assert.Len(t, b.WITAuthorities(), tt.expectedCount)
		})
	}
}

func TestRead(t *testing.T) {
	tests := []struct {
		name          string
		path          string
		expectedCount int
		expectedErr   string
	}{
		{
			name:          "valid with one key",
			path:          "testdata/jwks_valid_1.json",
			expectedCount: 1,
		},
		{
			name:          "valid with two keys",
			path:          "testdata/jwks_valid_2.json",
			expectedCount: 2,
		},
		{
			name:          "unknown key type is ignored",
			path:          "testdata/jwks_unknown_kty.json",
			expectedCount: 1,
		},
		{
			name:        "unreadable reader",
			path:        "testdata/does-not-exist.json",
			expectedErr: "witbundle: unable to read: invalid argument",
		},
		{
			name:        "missing kid",
			path:        "testdata/jwks_missing_kid.json",
			expectedErr: "witbundle: error adding authority 1 of JWKS: keyID cannot be empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The Open call is expected to fail in the unreadable reader
			// case, which makes Read fail when reading from the nil file.
			file, _ := os.Open(tt.path)
			defer file.Close()

			b, err := witbundle.Read(td, file)
			if tt.expectedErr != "" {
				require.EqualError(t, err, tt.expectedErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, td, b.TrustDomain())
			assert.Len(t, b.WITAuthorities(), tt.expectedCount)
		})
	}
}

func TestEqual(t *testing.T) {
	key1 := test.NewEC256Key(t)
	key2 := test.NewEC256Key(t)

	empty := witbundle.New(td)
	empty2 := witbundle.New(td2)

	authorities1 := witbundle.FromWITAuthorities(td, map[string]crypto.PublicKey{"key-1": key1.Public()})
	authorities2 := witbundle.FromWITAuthorities(td, map[string]crypto.PublicKey{"key-2": key2.Public()})

	tests := []struct {
		name        string
		a           *witbundle.Bundle
		b           *witbundle.Bundle
		expectEqual bool
	}{
		{
			name:        "empty equal",
			a:           empty,
			b:           empty,
			expectEqual: true,
		},
		{
			name:        "different trust domains",
			a:           empty,
			b:           empty2,
			expectEqual: false,
		},
		{
			name:        "WIT authorities equal",
			a:           authorities1,
			b:           authorities1,
			expectEqual: true,
		},
		{
			name:        "WIT authorities empty and not empty",
			a:           empty,
			b:           authorities1,
			expectEqual: false,
		},
		{
			name:        "WIT authorities not empty but not equal",
			a:           authorities1,
			b:           authorities2,
			expectEqual: false,
		},
		{
			name:        "nil and not nil",
			a:           nil,
			b:           empty,
			expectEqual: false,
		},
		{
			name:        "both nil",
			a:           nil,
			b:           nil,
			expectEqual: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expectEqual, tt.a.Equal(tt.b))
		})
	}
}

func TestClone(t *testing.T) {
	key := test.NewEC256Key(t)
	original := witbundle.FromWITAuthorities(td, map[string]crypto.PublicKey{"key-1": key.Public()})

	cloned := original.Clone()
	require.True(t, original.Equal(cloned))

	// Mutating the clone must not affect the original.
	cloned.RemoveWITAuthority("key-1")
	assert.True(t, original.HasWITAuthority("key-1"))
}

func TestGetWITBundleForTrustDomain(t *testing.T) {
	b := witbundle.New(td)

	t.Run("matching trust domain", func(t *testing.T) {
		got, err := b.GetWITBundleForTrustDomain(td)
		require.NoError(t, err)
		assert.Same(t, b, got)
	})

	t.Run("mismatched trust domain", func(t *testing.T) {
		_, err := b.GetWITBundleForTrustDomain(td2)
		require.EqualError(t, err, `witbundle: no WIT bundle for trust domain "other.org"`)
	})
}

func TestMLDSAAuthorities(t *testing.T) {
	authorities := map[string]crypto.PublicKey{}
	expectedAlg := map[string]string{}
	for i, params := range test.MLDSAParameters {
		kid := fmt.Sprintf("key-%d", i)
		authorities[kid] = test.NewMLDSAKey(t, params).Public()
		expectedAlg[kid] = params // JOSE alg names match the FIPS 204 names
	}
	bundle := witbundle.FromWITAuthorities(td, authorities)

	data, err := bundle.Marshal()
	require.NoError(t, err)

	// RFC 9964: ML-DSA keys use the AKP key type and must carry "alg".
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(data, &jwks))
	require.Len(t, jwks.Keys, len(test.MLDSAParameters))
	for _, key := range jwks.Keys {
		require.Equal(t, "AKP", key["kty"])
		require.Equal(t, expectedAlg[key["kid"].(string)], key["alg"])
	}

	parsed, err := witbundle.Parse(td, data)
	require.NoError(t, err)
	require.True(t, bundle.Equal(parsed))
	require.True(t, bundle.Equal(bundle.Clone()))

	// Swapping one key for a different ML-DSA key makes the bundles unequal.
	other := bundle.Clone()
	swapped := maps.Clone(authorities)
	swapped["key-0"] = test.NewMLDSAKey(t, test.MLDSAParameters[0]).Public()
	other.SetWITAuthorities(swapped)
	require.False(t, bundle.Equal(other))
}

func TestEqualConcurrentWithWriters(t *testing.T) {
	// Equal must be safe to call while either bundle is being modified, and
	// a bundle must always be equal to itself.
	authorities := map[string]crypto.PublicKey{"key-1": test.NewEC256Key(t).Public()}
	a := witbundle.New(td)
	b := witbundle.New(td)

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				_ = a.Equal(b)
				_ = b.Equal(a)
				if !a.Equal(a) { //nolint:gocritic // comparing a bundle with itself is the point
					t.Error("bundle is not equal to itself")
				}
			}
		})
		wg.Go(func() {
			for range 1000 {
				a.SetWITAuthorities(authorities)
				a.SetWITAuthorities(nil)
				b.RemoveWITAuthority("key-1")
			}
		})
	}
	wg.Wait()
}
