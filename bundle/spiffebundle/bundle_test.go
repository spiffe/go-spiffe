package spiffebundle_test

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/exp/bundle/witbundle"
	"github.com/spiffe/go-spiffe/v2/internal/cryptoutil"
	"github.com/spiffe/go-spiffe/v2/internal/test"
	"github.com/spiffe/go-spiffe/v2/internal/test/errstrings"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testCase struct {
	filePath, err  string
	refreshHint    time.Duration
	sequenceNumber uint64
	keysCount      int
	witKeysCount   int
}

var (
	td        = spiffeid.RequireTrustDomainFromString("domain.test")
	td2       = spiffeid.RequireTrustDomainFromString("domain2.test")
	x509Cert1 = &x509.Certificate{
		Raw: []byte("CERT 1"),
	}
	x509Cert2 = &x509.Certificate{
		Raw: []byte("CERT 2"),
	}
	testCases = []testCase{
		{
			filePath: "testdata/does-not-exist.json",
		},
		{
			filePath:  "testdata/spiffebundle_valid_1.json",
			keysCount: 1,
		},
		{
			filePath:       "testdata/spiffebundle_valid_2.json",
			keysCount:      6,
			refreshHint:    60 * time.Second,
			sequenceNumber: 1,
		},
		{
			filePath: "testdata/spiffebundle_missing_kid.json",
			err:      "spiffebundle: error adding authority 1 of JWKS: keyID cannot be empty",
		},
		{
			filePath: "testdata/spiffebundle_no_keys.json",
			err:      "spiffebundle: no authorities found",
		},
		{
			filePath: "testdata/spiffebundle_multiple_x509.json",
			err:      "spiffebundle: expected a single certificate in x509-svid entry 0; got 2",
		},
		{
			// Keys with an unsupported kty, a missing use or an unknown use
			// are ignored, leaving the same authorities as valid_1
			filePath:  "testdata/spiffebundle_ignored_keys.json",
			keysCount: 1,
		},
		{
			// Only a member named use in lower case is the use of a key.
			// Members that differ from it in case don't replace it and don't
			// stand in for it when it is missing.
			filePath:  "testdata/spiffebundle_use_member_case.json",
			keysCount: 1,
		},
		{
			filePath:       "testdata/spiffebundle_valid_with_wit.json",
			keysCount:      2,
			witKeysCount:   2,
			refreshHint:    60 * time.Second,
			sequenceNumber: 1,
		},
	}
)

func TestNew(t *testing.T) {
	b := spiffebundle.New(td)
	require.NotNil(t, b)
	require.Len(t, b.JWTAuthorities(), 0)
	require.Len(t, b.WITAuthorities(), 0)
	require.Equal(t, td, b.TrustDomain())
}

func TestLoad(t *testing.T) {
	testCases[0].err = "spiffebundle: unable to read SPIFFE bundle: open testdata/does-not-exist.json: " + errstrings.FileNotFound

	for _, testCase := range testCases {
		t.Run(testCase.filePath, func(t *testing.T) {
			bundle, err := spiffebundle.Load(td, testCase.filePath)
			checkBundleProperties(t, err, testCase, bundle)
		})
	}
}

func TestRead(t *testing.T) {
	testCases[0].err = "spiffebundle: unable to read: invalid argument"

	for _, testCase := range testCases {
		t.Run(testCase.filePath, func(t *testing.T) {
			// we expect the Open call to fail in some cases
			file, _ := os.Open(testCase.filePath)
			defer file.Close()

			bundle, err := spiffebundle.Read(td, file)
			checkBundleProperties(t, err, testCase, bundle)
		})
	}
}

func TestParse(t *testing.T) {
	testCases[0].err = "spiffebundle: unable to parse JWKS: unexpected end of JSON input"

	for _, testCase := range testCases {
		t.Run(testCase.filePath, func(t *testing.T) {
			// we expect the ReadFile call to fail in some cases
			bundleBytes, _ := os.ReadFile(testCase.filePath)

			bundle, err := spiffebundle.Parse(td, bundleBytes)
			checkBundleProperties(t, err, testCase, bundle)
		})
	}
}

func TestFromX509Bundle(t *testing.T) {
	xb := x509bundle.FromX509Authorities(td, []*x509.Certificate{x509Cert1})
	sb := spiffebundle.FromX509Bundle(xb)
	require.NotNil(t, sb)
	assert.Equal(t, xb.X509Authorities(), sb.X509Authorities())
}

func TestFromJWTBundle(t *testing.T) {
	jb := jwtbundle.New(td)
	err := jb.AddJWTAuthority("key-1", "test-1")
	require.NoError(t, err)
	sb := spiffebundle.FromJWTBundle(jb)
	require.NotNil(t, sb)
	assert.Equal(t, jb.JWTAuthorities(), sb.JWTAuthorities())
}

func TestFromX509Authorities(t *testing.T) {
	x509Authorities := []*x509.Certificate{x509Cert1, x509Cert2}
	b := spiffebundle.FromX509Authorities(td, x509Authorities)
	require.NotNil(t, b)
	assert.Equal(t, b.X509Authorities(), x509Authorities)
}

func TestFromJWTAuthorities(t *testing.T) {
	jwtAuthorities := map[string]crypto.PublicKey{
		"key-1": "test-1",
		"key-2": "test-2",
	}
	b := spiffebundle.FromJWTAuthorities(td, jwtAuthorities)
	require.NotNil(t, b)
	assert.Equal(t, b.JWTAuthorities(), jwtAuthorities)
}

func TestTrustDomain(t *testing.T) {
	b := spiffebundle.New(td)
	btd := b.TrustDomain()
	require.Equal(t, td, btd)
}

func TestJWTAuthoritiesCRUD(t *testing.T) {
	// Test AddJWTAuthority (missing authority)
	b := spiffebundle.New(td)
	err := b.AddJWTAuthority("", "test-1")
	require.EqualError(t, err, "spiffebundle: keyID cannot be empty")

	// Test AddJWTAuthority (new authority)
	err = b.AddJWTAuthority("key-1", "test-1")
	require.NoError(t, err)

	// Test JWTAuthorities
	jwtAuthorities := b.JWTAuthorities()
	require.Equal(t, map[string]crypto.PublicKey{"key-1": "test-1"}, jwtAuthorities)

	err = b.AddJWTAuthority("key-2", "test-2")
	require.NoError(t, err)

	jwtAuthorities = b.JWTAuthorities()
	require.Equal(t, map[string]crypto.PublicKey{
		"key-1": "test-1",
		"key-2": "test-2",
	}, jwtAuthorities)

	// Test FindJWTAuthority
	jwtAuthority, ok := b.FindJWTAuthority("key-1")
	require.True(t, ok)
	require.Equal(t, "test-1", jwtAuthority)

	jwtAuthority, ok = b.FindJWTAuthority("key-3")
	require.Nil(t, jwtAuthority)
	require.False(t, ok)

	require.Equal(t, true, b.HasJWTAuthority("key-1"))
	b.RemoveJWTAuthority("key-3")

	require.Equal(t, 2, len(b.JWTAuthorities()))
	require.Equal(t, true, b.HasJWTAuthority("key-1"))
	require.Equal(t, true, b.HasJWTAuthority("key-2"))

	// Test RemoveJWTAuthority
	b.RemoveJWTAuthority("key-2")
	require.Equal(t, 1, len(b.JWTAuthorities()))
	require.Equal(t, true, b.HasJWTAuthority("key-1"))

	// Test AddJWTAuthority (update authority)
	err = b.AddJWTAuthority("key-1", "test-1-updated")
	require.NoError(t, err)
	jwtAuthorities = b.JWTAuthorities()
	require.Equal(t, map[string]crypto.PublicKey{
		"key-1": "test-1-updated",
	}, jwtAuthorities)
}

func TestX509AuthoritiesCRUD(t *testing.T) {
	// Test X509Authorities and HasX509Authority
	b := spiffebundle.New(td)
	require.Len(t, b.X509Authorities(), 0)
	require.Equal(t, false, b.HasX509Authority(x509Cert1))

	// Test AddX509Authority
	b.AddX509Authority(x509Cert1)
	require.Len(t, b.X509Authorities(), 1)
	require.Equal(t, true, b.HasX509Authority(x509Cert1))

	b.AddX509Authority(x509Cert1)
	require.Len(t, b.X509Authorities(), 1)
	require.Equal(t, true, b.HasX509Authority(x509Cert1))

	b.AddX509Authority(x509Cert2)
	require.Len(t, b.X509Authorities(), 2)
	require.Equal(t, true, b.HasX509Authority(x509Cert2))

	// Test RemoveX509Authority
	b.RemoveX509Authority(x509Cert1)
	require.Len(t, b.X509Authorities(), 1)
	require.Equal(t, true, b.HasX509Authority(x509Cert2))

	b.RemoveX509Authority(x509Cert2)
	require.Len(t, b.X509Authorities(), 0)
}

func TestRefreshHint(t *testing.T) {
	b := spiffebundle.New(td)
	rh, ok := b.RefreshHint()
	assert.Equal(t, false, ok)
	assert.Equal(t, time.Duration(0), rh)

	b.SetRefreshHint(30 * time.Second)
	rh, ok = b.RefreshHint()
	assert.Equal(t, true, ok)
	assert.Equal(t, 30*time.Second, rh)

	b.ClearRefreshHint()
	rh, ok = b.RefreshHint()
	assert.Equal(t, false, ok)
	assert.Equal(t, time.Duration(0), rh)
}

func TestSequenceNumber(t *testing.T) {
	b := spiffebundle.New(td)
	sn, ok := b.SequenceNumber()
	assert.Equal(t, false, ok)
	assert.Equal(t, uint64(0), sn)

	b.SetSequenceNumber(5)
	sn, ok = b.SequenceNumber()
	assert.Equal(t, true, ok)
	assert.Equal(t, uint64(5), sn)

	b.ClearSequenceNumber()
	sn, ok = b.SequenceNumber()
	assert.Equal(t, false, ok)
	assert.Equal(t, uint64(0), sn)
}

func TestMarshal(t *testing.T) {
	// Load a bundle to marshal
	bundle, err := spiffebundle.Load(td, "testdata/spiffebundle_valid_2.json")
	require.NoError(t, err)

	// Marshal the bundle
	bundleBytesMarshal, err := bundle.Marshal()
	require.NoError(t, err)

	// Parse the marshaled bundle
	bundleParsed, err := spiffebundle.Parse(td, bundleBytesMarshal)
	require.NoError(t, err)

	// Assert that the marshaled bundle is equal to the parsed bundle
	assert.Equal(t, bundleParsed, bundle)
}

func TestMarshalEmpty(t *testing.T) {
	bundle := spiffebundle.New(td)

	data, err := bundle.Marshal()
	require.NoError(t, err)
	require.Equal(t, `{"keys":[]}`, string(data))

	parsed, err := spiffebundle.Parse(td, data)
	require.NoError(t, err)
	assert.True(t, bundle.Equal(parsed))

	bundle.SetRefreshHint(60 * time.Second)
	bundle.SetSequenceNumber(1)

	data, err = bundle.Marshal()
	require.NoError(t, err)
	require.Equal(t, `{"keys":[],"spiffe_sequence":1,"spiffe_refresh_hint":60}`, string(data))

	parsed, err = spiffebundle.Parse(td, data)
	require.NoError(t, err)
	assert.True(t, bundle.Equal(parsed))
}

func TestMarshalEmptyKeyID(t *testing.T) {
	key := test.NewEC256Key(t).Public()

	t.Run("FromJWTAuthorities", func(t *testing.T) {
		b := spiffebundle.FromJWTAuthorities(td, map[string]crypto.PublicKey{"": key})
		out, err := b.Marshal()
		require.EqualError(t, err, "spiffebundle: keyID cannot be empty")
		require.Nil(t, out)
	})

	t.Run("SetJWTAuthorities", func(t *testing.T) {
		b := spiffebundle.New(td)
		b.SetJWTAuthorities(map[string]crypto.PublicKey{"": key, "key-1": key})
		out, err := b.Marshal()
		require.EqualError(t, err, "spiffebundle: keyID cannot be empty")
		require.Nil(t, out)
	})

	t.Run("FromWITAuthorities", func(t *testing.T) {
		b := spiffebundle.FromWITAuthorities(td, map[string]crypto.PublicKey{"": key})
		out, err := b.Marshal()
		require.EqualError(t, err, "spiffebundle: keyID cannot be empty")
		require.Nil(t, out)
	})

	t.Run("SetWITAuthorities", func(t *testing.T) {
		b := spiffebundle.New(td)
		b.SetWITAuthorities(map[string]crypto.PublicKey{"": key, "key-1": key})
		out, err := b.Marshal()
		require.EqualError(t, err, "spiffebundle: keyID cannot be empty")
		require.Nil(t, out)
	})
}

func TestX509Bundle(t *testing.T) {
	sb := spiffebundle.New(td)
	sb.AddX509Authority(x509Cert1)
	xb := sb.X509Bundle()
	require.Equal(t, true, xb.HasX509Authority(x509Cert1))
}

func TestJWTBundle(t *testing.T) {
	sb := spiffebundle.New(td)
	err := sb.AddJWTAuthority("key-1", "test-1")
	require.NoError(t, err)
	jb := sb.JWTBundle()
	require.Equal(t, true, jb.HasJWTAuthority("key-1"))
}

func TestGetBundleForTrustDomain(t *testing.T) {
	b := spiffebundle.New(td)
	b1, err := b.GetBundleForTrustDomain(td)
	require.NoError(t, err)
	require.Equal(t, b, b1)

	b2, err := b.GetBundleForTrustDomain(td2)
	require.Nil(t, b2)
	require.EqualError(t, err, `spiffebundle: no SPIFFE bundle for trust domain "domain2.test"`)
}

func TestGetX509BundleForTrustDomain(t *testing.T) {
	xb1 := x509bundle.FromX509Authorities(td, []*x509.Certificate{x509Cert1, x509Cert2})
	sb := spiffebundle.FromX509Bundle(xb1)
	xb2, err := sb.GetX509BundleForTrustDomain(td)
	require.NoError(t, err)
	require.Equal(t, xb1, xb2)

	xb2, err = sb.GetX509BundleForTrustDomain(td2)
	require.Nil(t, xb2)
	require.EqualError(t, err, `spiffebundle: no X.509 bundle for trust domain "domain2.test"`)
}

func TestGetJWTBundleForTrustDomain(t *testing.T) {
	jb1 := jwtbundle.FromJWTAuthorities(td, map[string]crypto.PublicKey{"key-1": "test-1"})
	sb := spiffebundle.FromJWTBundle(jb1)
	jb2, err := sb.GetJWTBundleForTrustDomain(td)
	require.NoError(t, err)
	require.Equal(t, jb1, jb2)

	jb2, err = sb.GetJWTBundleForTrustDomain(td2)
	require.Nil(t, jb2)
	require.EqualError(t, err, `spiffebundle: no JWT bundle for trust domain "domain2.test"`)
}

func TestEqual(t *testing.T) {
	ca1 := test.NewCA(t, td)
	ca2 := test.NewCA(t, td2)

	empty := spiffebundle.New(td)
	empty2 := spiffebundle.New(td2)

	refreshHint1 := spiffebundle.New(td)
	refreshHint1.SetRefreshHint(time.Second)
	refreshHint2 := spiffebundle.New(td)
	refreshHint2.SetRefreshHint(time.Second * 2)

	sequenceNumber1 := spiffebundle.New(td)
	sequenceNumber1.SetSequenceNumber(1)
	sequenceNumber2 := spiffebundle.New(td)
	sequenceNumber2.SetSequenceNumber(2)

	x509Authorities1 := spiffebundle.FromX509Authorities(td, ca1.X509Authorities())
	x509Authorities2 := spiffebundle.FromX509Authorities(td, ca2.X509Authorities())

	jwtAuthorities1 := spiffebundle.FromJWTAuthorities(td, ca1.JWTAuthorities())
	jwtAuthorities2 := spiffebundle.FromJWTAuthorities(td, ca2.JWTAuthorities())

	for _, tt := range []struct {
		name        string
		a           *spiffebundle.Bundle
		b           *spiffebundle.Bundle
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
			name:        "refresh hint equal",
			a:           refreshHint1,
			b:           refreshHint1,
			expectEqual: true,
		},
		{
			name:        "refresh hint nil and non-nil",
			a:           empty,
			b:           refreshHint1,
			expectEqual: false,
		},
		{
			name:        "refresh hint non-nil but not equal",
			a:           refreshHint1,
			b:           refreshHint2,
			expectEqual: false,
		},
		{
			name:        "sequence number equal",
			a:           sequenceNumber1,
			b:           sequenceNumber1,
			expectEqual: true,
		},
		{
			name:        "sequence number nil and non-nil",
			a:           empty,
			b:           sequenceNumber1,
			expectEqual: false,
		},
		{
			name:        "sequence number non-nil but not equal",
			a:           sequenceNumber1,
			b:           sequenceNumber2,
			expectEqual: false,
		},
		{
			name:        "X509 authorities equal",
			a:           x509Authorities1,
			b:           x509Authorities1,
			expectEqual: true,
		},
		{
			name:        "X509 authorities empty and not empty",
			a:           empty,
			b:           x509Authorities1,
			expectEqual: false,
		},
		{
			name:        "X509 authorities not empty but not equal",
			a:           x509Authorities1,
			b:           x509Authorities2,
			expectEqual: false,
		},
		{
			name:        "JWT authorities equal",
			a:           jwtAuthorities1,
			b:           jwtAuthorities1,
			expectEqual: true,
		},
		{
			name:        "JWT authorities empty and not empty",
			a:           empty,
			b:           jwtAuthorities1,
			expectEqual: false,
		},
		{
			name:        "JWT authorities not empty but not equal",
			a:           jwtAuthorities1,
			b:           jwtAuthorities2,
			expectEqual: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expectEqual, tt.a.Equal(tt.b))
		})
	}
}

func TestClone(t *testing.T) {
	// Load a bundle to clone
	original, err := spiffebundle.Load(td, "testdata/spiffebundle_valid_2.json")
	require.NoError(t, err)

	cloned := original.Clone()
	require.True(t, original.Equal(cloned))
}

func checkBundleProperties(t *testing.T, err error, tc testCase, b *spiffebundle.Bundle) {
	if tc.err != "" {
		require.EqualError(t, err, tc.err)
		return
	}
	require.NoError(t, err)
	require.NotNil(t, b)
	assert.Len(t, b.JWTAuthorities(), tc.keysCount)
	assert.Len(t, b.WITAuthorities(), tc.witKeysCount)
	rh, ok := b.RefreshHint()
	if tc.refreshHint > 0 {
		assert.Equal(t, true, ok)
		assert.Equal(t, tc.refreshHint, rh)
	}
	sn, ok := b.SequenceNumber()
	if tc.sequenceNumber > 0 {
		assert.Equal(t, true, ok)
		assert.Equal(t, tc.sequenceNumber, sn)
	}
}

func TestFromWITAuthorities(t *testing.T) {
	witAuthorities := map[string]crypto.PublicKey{
		"key-1": "test-1",
		"key-2": "test-2",
	}
	b := spiffebundle.FromWITAuthorities(td, witAuthorities)
	require.NotNil(t, b)
	assert.Equal(t, witAuthorities, b.WITAuthorities())
}

func TestFromWITBundle(t *testing.T) {
	witAuthorities := map[string]crypto.PublicKey{
		"key-1": "test-1",
	}
	wb := witbundle.FromWITAuthorities(td, witAuthorities)
	sb := spiffebundle.FromWITBundle(wb)
	require.NotNil(t, sb)
	assert.Equal(t, witAuthorities, sb.WITAuthorities())
}

func TestWITAuthoritiesCRUD(t *testing.T) {
	// Test AddWITAuthority (missing key ID)
	b := spiffebundle.New(td)
	err := b.AddWITAuthority("", "test-1")
	require.EqualError(t, err, "spiffebundle: keyID cannot be empty")

	// Test AddWITAuthority (new authority)
	err = b.AddWITAuthority("key-1", "test-1")
	require.NoError(t, err)

	// Test WITAuthorities
	witAuthorities := b.WITAuthorities()
	require.Equal(t, map[string]crypto.PublicKey{"key-1": "test-1"}, witAuthorities)

	err = b.AddWITAuthority("key-2", "test-2")
	require.NoError(t, err)

	witAuthorities = b.WITAuthorities()
	require.Equal(t, map[string]crypto.PublicKey{
		"key-1": "test-1",
		"key-2": "test-2",
	}, witAuthorities)

	// Test FindWITAuthority
	witAuthority, ok := b.FindWITAuthority("key-1")
	require.True(t, ok)
	require.Equal(t, "test-1", witAuthority)

	witAuthority, ok = b.FindWITAuthority("key-3")
	require.Nil(t, witAuthority)
	require.False(t, ok)

	require.True(t, b.HasWITAuthority("key-1"))
	b.RemoveWITAuthority("key-3") // no-op

	require.Equal(t, 2, len(b.WITAuthorities()))
	require.True(t, b.HasWITAuthority("key-1"))
	require.True(t, b.HasWITAuthority("key-2"))

	// Test RemoveWITAuthority
	b.RemoveWITAuthority("key-2")
	require.Equal(t, 1, len(b.WITAuthorities()))
	require.True(t, b.HasWITAuthority("key-1"))

	// Test AddWITAuthority (update authority)
	err = b.AddWITAuthority("key-1", "test-1-updated")
	require.NoError(t, err)
	witAuthorities = b.WITAuthorities()
	require.Equal(t, map[string]crypto.PublicKey{
		"key-1": "test-1-updated",
	}, witAuthorities)

	// Test SetWITAuthorities
	b.SetWITAuthorities(map[string]crypto.PublicKey{"key-3": "test-3"})
	require.Equal(t, map[string]crypto.PublicKey{"key-3": "test-3"}, b.WITAuthorities())
}

func TestMarshalWithWIT(t *testing.T) {
	bundle, err := spiffebundle.Load(td, "testdata/spiffebundle_valid_with_wit.json")
	require.NoError(t, err)

	bundleBytesMarshal, err := bundle.Marshal()
	require.NoError(t, err)

	bundleParsed, err := spiffebundle.Parse(td, bundleBytesMarshal)
	require.NoError(t, err)

	assert.Equal(t, bundle.WITAuthorities(), bundleParsed.WITAuthorities())
}

func TestMarshalIsDeterministic(t *testing.T) {
	bundle := spiffebundle.New(td)
	var wantKeys []string
	for i := range 10 {
		keyID := fmt.Sprintf("jwt-key-%d", i)
		require.NoError(t, bundle.AddJWTAuthority(keyID, test.NewEC256Key(t).Public()))
		wantKeys = append(wantKeys, "jwt-svid/"+keyID)
	}
	for i := range 10 {
		keyID := fmt.Sprintf("wit-key-%d", i)
		require.NoError(t, bundle.AddWITAuthority(keyID, test.NewEC256Key(t).Public()))
		wantKeys = append(wantKeys, "wit-svid/"+keyID)
	}

	first, err := bundle.Marshal()
	require.NoError(t, err)
	for range 10 {
		next, err := bundle.Marshal()
		require.NoError(t, err)
		require.Equal(t, string(first), string(next))
	}

	var jwks jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal(first, &jwks))
	var keys []string
	for _, key := range jwks.Keys {
		keys = append(keys, key.Use+"/"+key.KeyID)
	}
	assert.Equal(t, wantKeys, keys)
}

func TestEmptyWithWIT(t *testing.T) {
	b := spiffebundle.New(td)
	require.True(t, b.Empty())

	err := b.AddWITAuthority("key-1", "test-1")
	require.NoError(t, err)
	require.False(t, b.Empty())
}

func TestEqualWithWIT(t *testing.T) {
	ca1 := test.NewCA(t, td)
	ca2 := test.NewCA(t, td2)

	witAuthorities1 := spiffebundle.FromWITAuthorities(td, ca1.JWTAuthorities())
	witAuthorities2 := spiffebundle.FromWITAuthorities(td, ca2.JWTAuthorities())
	empty := spiffebundle.New(td)

	require.Equal(t, td, witAuthorities1.TrustDomain())
	// Verify reflexivity and symmetry of equality
	require.True(t, witAuthorities1.Equal(witAuthorities1.Clone()))
	require.False(t, witAuthorities1.Equal(witAuthorities2))
	require.False(t, empty.Equal(witAuthorities1))
}

func TestCloneWithWIT(t *testing.T) {
	ca1 := test.NewCA(t, td)
	b := spiffebundle.FromWITAuthorities(td, ca1.JWTAuthorities())
	cloned := b.Clone()
	require.True(t, b.Equal(cloned))
	// Verify independence: modifying original doesn't affect clone
	err := b.AddWITAuthority("key-extra", "does-not-matter")
	require.NoError(t, err)
	require.False(t, cloned.HasWITAuthority("key-extra"))
}

func TestWITBundle(t *testing.T) {
	sb := spiffebundle.New(td)
	err := sb.AddWITAuthority("key-1", "test-1")
	require.NoError(t, err)
	wb := sb.WITBundle()
	require.NotNil(t, wb)
	_, ok := wb.FindWITAuthority("key-1")
	require.True(t, ok)
}

func TestGetWITBundleForTrustDomain(t *testing.T) {
	witAuthorities := map[string]crypto.PublicKey{"key-1": "test-1"}
	wb1 := witbundle.FromWITAuthorities(td, witAuthorities)
	sb := spiffebundle.FromWITBundle(wb1)
	wb2, err := sb.GetWITBundleForTrustDomain(td)
	require.NoError(t, err)
	require.Equal(t, wb1, wb2)

	wb2, err = sb.GetWITBundleForTrustDomain(td2)
	require.Nil(t, wb2)
	require.EqualError(t, err, `spiffebundle: no WIT bundle for trust domain "domain2.test"`)
}

func TestGetBundleForTrustDomainConcurrentWithWriters(t *testing.T) {
	// The Get*BundleForTrustDomain methods must not deadlock when they run
	// concurrently with methods that modify the bundle.
	sb := spiffebundle.New(td)

	const iterations = 1000
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range iterations {
					_, _ = sb.GetX509BundleForTrustDomain(td)
					_, _ = sb.GetJWTBundleForTrustDomain(td)
					_, _ = sb.GetWITBundleForTrustDomain(td)
				}
			})
			wg.Go(func() {
				for range iterations {
					sb.SetX509Authorities([]*x509.Certificate{x509Cert1})
					sb.SetJWTAuthorities(map[string]crypto.PublicKey{"key-1": "test-1"})
					sb.SetWITAuthorities(map[string]crypto.PublicKey{"key-1": "test-1"})
				}
			})
		}
		wg.Wait()
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for concurrent bundle reads and writes; possible deadlock")
	}
}

func TestEqualConcurrentWithWriters(t *testing.T) {
	// Equal must be safe to call while either bundle is being modified, and
	// a bundle must always be equal to itself.
	ca := test.NewCA(t, td)
	a := spiffebundle.New(td)
	b := spiffebundle.New(td)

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
				a.SetX509Authorities(ca.X509Authorities())
				a.SetJWTAuthorities(ca.JWTAuthorities())
				a.SetWITAuthorities(ca.JWTAuthorities())
				a.SetRefreshHint(time.Minute)
				a.SetSequenceNumber(1)
				a.SetX509Authorities(nil)
				a.SetJWTAuthorities(nil)
				a.SetWITAuthorities(nil)
				a.ClearRefreshHint()
				a.ClearSequenceNumber()
				b.SetX509Authorities(nil)
				b.RemoveJWTAuthority("key-1")
				b.RemoveWITAuthority("key-1")
				b.ClearRefreshHint()
				b.ClearSequenceNumber()
			}
		})
	}
	wg.Wait()
}

func TestMLDSAAuthorities(t *testing.T) {
	var x509Authorities []*x509.Certificate
	jwtAuthorities := map[string]crypto.PublicKey{}
	witAuthorities := map[string]crypto.PublicKey{}
	for _, params := range test.MLDSAParameters {
		cert, _ := test.CreateCACertificate(t, nil, nil, test.WithKey(test.NewMLDSAKey(t, params)))
		x509Authorities = append(x509Authorities, cert)
		jwtAuthorities["jwt-"+params] = test.NewMLDSAKey(t, params).Public()
		witAuthorities["wit-"+params] = test.NewMLDSAKey(t, params).Public()
	}

	bundle := spiffebundle.New(td)
	bundle.SetX509Authorities(x509Authorities)
	bundle.SetJWTAuthorities(jwtAuthorities)
	bundle.SetWITAuthorities(witAuthorities)

	data, err := bundle.Marshal()
	require.NoError(t, err)

	parsed, err := spiffebundle.Parse(td, data)
	require.NoError(t, err)
	require.Equal(t, x509Authorities, parsed.X509Authorities())
	requireMLDSAAuthoritiesEqual(t, jwtAuthorities, parsed.JWTAuthorities())
	requireMLDSAAuthoritiesEqual(t, witAuthorities, parsed.WITAuthorities())
	require.True(t, bundle.Equal(parsed))
}

// requireMLDSAAuthoritiesEqual checks that actual holds the same ML-DSA keys
// under the same key IDs as expected.
func requireMLDSAAuthoritiesEqual(t *testing.T, expected, actual map[string]crypto.PublicKey) {
	t.Helper()
	require.Len(t, actual, len(expected))
	for kid, want := range expected {
		got, ok := actual[kid]
		require.True(t, ok, "missing authority %q", kid)
		equal, err := cryptoutil.PublicKeyEqual(want, got)
		require.NoError(t, err)
		require.True(t, equal, "authority %q does not match", kid)
	}
}
