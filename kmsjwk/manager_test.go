package kmsjwk

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/go-jose/go-jose/v3"
)

var errNotFound = errors.New("not found")

type fakeKMS struct {
	keys           map[string]*rsa.PrivateKey
	getPublicCalls atomic.Int32
	signCalls      atomic.Int32
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	f.getPublicCalls.Add(1)
	id := aws.ToString(in.KeyId)
	priv, ok := f.keys[id]
	if !ok {
		return nil, errors.New("key not found")
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{
		KeyId:     aws.String(id),
		PublicKey: der,
	}, nil
}

func (f *fakeKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	f.signCalls.Add(1)
	id := aws.ToString(in.KeyId)
	priv, ok := f.keys[id]
	if !ok {
		return nil, errors.New("key not found")
	}
	if in.MessageType != types.MessageTypeDigest {
		return nil, errors.New("expected DIGEST message type")
	}
	if in.SigningAlgorithm != types.SigningAlgorithmSpecRsassaPkcs1V15Sha256 {
		return nil, errors.New("expected RSASSA_PKCS1_V1_5_SHA_256")
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, in.Message)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{
		KeyId:     aws.String(id),
		Signature: sig,
	}, nil
}

type fakeFallback struct {
	sets           map[string]*jose.JSONWebKeySet
	generate       *rsa.PrivateKey
	getKeySetCalls atomic.Int32
	getKeyCalls    atomic.Int32
}

func (f *fakeFallback) GenerateAndPersistKeySet(_ context.Context, set, kid, alg, use string) (*jose.JSONWebKeySet, error) {
	if _, ok := f.sets[set]; !ok && f.generate != nil {
		f.sets[set] = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: f.generate, KeyID: "generated-sql-kid", Algorithm: alg, Use: use}}}
	}
	return f.sets[set], nil
}

func (f *fakeFallback) AddKey(_ context.Context, _ string, _ *jose.JSONWebKey) error { return nil }

func (f *fakeFallback) AddKeySet(_ context.Context, _ string, _ *jose.JSONWebKeySet) error {
	return nil
}

func (f *fakeFallback) UpdateKey(_ context.Context, _ string, _ *jose.JSONWebKey) error { return nil }

func (f *fakeFallback) UpdateKeySet(_ context.Context, _ string, _ *jose.JSONWebKeySet) error {
	return nil
}

func (f *fakeFallback) GetKey(_ context.Context, set, kid string) (*jose.JSONWebKeySet, error) {
	f.getKeyCalls.Add(1)
	s, ok := f.sets[set]
	if !ok {
		return nil, errNotFound
	}
	for _, k := range s.Keys {
		if k.KeyID == kid {
			return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k}}, nil
		}
	}
	return nil, errNotFound
}

func (f *fakeFallback) GetKeySet(_ context.Context, set string) (*jose.JSONWebKeySet, error) {
	f.getKeySetCalls.Add(1)
	s, ok := f.sets[set]
	if !ok {
		return nil, errNotFound
	}
	return s, nil
}

func (f *fakeFallback) DeleteKey(_ context.Context, set, kid string) error {
	s, ok := f.sets[set]
	if !ok {
		return errNotFound
	}
	var kept []jose.JSONWebKey
	for _, k := range s.Keys {
		if k.KeyID != kid {
			kept = append(kept, k)
		}
	}
	s.Keys = kept
	return nil
}

func (f *fakeFallback) DeleteKeySet(_ context.Context, set string) error {
	delete(f.sets, set)
	return nil
}

func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return k
}

func TestSignVerifyAndJWKSSerialization(t *testing.T) {
	t.Parallel()

	activeARN := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	prevARN := "arn:aws:kms:us-east-2:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	activePriv := mustRSAKey(t)
	prevPriv := mustRSAKey(t)
	sqlPriv := mustRSAKey(t)

	kmsClient := &fakeKMS{
		keys: map[string]*rsa.PrivateKey{
			activeARN: activePriv,
			prevARN:   prevPriv,
		},
	}
	fallback := &fakeFallback{
		sets: map[string]*jose.JSONWebKeySet{
			"hydra.openid.id-token": {
				Keys: []jose.JSONWebKey{{
					Key:       sqlPriv,
					KeyID:     "legacy-sql-kid",
					Algorithm: string(jose.RS256),
					Use:       "sig",
				}},
			},
		},
	}

	managedErr := errors.New("kms managed")
	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {activeARN, prevARN},
	}, fallback, Options{
		IsNotFound:    func(err error) bool { return errors.Is(err, errNotFound) },
		ManagedKeyErr: managedErr,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	ks, err := mgr.GetKeySet(ctx, "hydra.openid.id-token")
	if err != nil {
		t.Fatalf("GetKeySet: %v", err)
	}
	if len(ks.Keys) != 3 {
		t.Fatalf("expected 3 keys (active KMS + prev KMS + legacy SQL public), got %d", len(ks.Keys))
	}

	// Only index 0 (active KMS key) may be non-public; prev KMS and legacy SQL must be public-only.
	if ks.Keys[0].IsPublic() {
		t.Fatal("active KMS key must not report IsPublic() == true")
	}
	if ks.Keys[0].KeyID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("unexpected active kid: %q", ks.Keys[0].KeyID)
	}
	if !ks.Keys[1].IsPublic() || ks.Keys[1].KeyID != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Fatalf("prev KMS key must be public with uuid kid, got isPublic=%v kid=%q", ks.Keys[1].IsPublic(), ks.Keys[1].KeyID)
	}
	if !ks.Keys[2].IsPublic() || ks.Keys[2].KeyID != "legacy-sql-kid" {
		t.Fatalf("legacy SQL key must be stripped to public-only, got isPublic=%v kid=%q", ks.Keys[2].IsPublic(), ks.Keys[2].KeyID)
	}

	// Sign a JWT payload via go-jose using the active OpaqueSigner JWK (exact Hydra/fosite path).
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       ks.Keys[0].Key,
	}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", ks.Keys[0].KeyID))
	if err != nil {
		t.Fatalf("jose.NewSigner: %v", err)
	}
	payload := []byte(`{"iss":"https://iam.eks.example/","sub":"user-1"}`)
	jwsObj, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("signer.Sign: %v", err)
	}
	compact, err := jwsObj.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize: %v", err)
	}
	if kmsClient.signCalls.Load() != 1 {
		t.Fatalf("expected 1 kms.Sign call, got %d", kmsClient.signCalls.Load())
	}

	// Publish public JWKS (same as Hydra /.well-known/jwks.json) and verify the signed JWT against it.
	pubSet := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, len(ks.Keys))}
	for i, k := range ks.Keys {
		pubSet.Keys[i] = toPublicJWK(k)
	}
	jwksJSON, err := json.Marshal(pubSet)
	if err != nil {
		t.Fatalf("marshal public JWKS: %v", err)
	}
	var parsedJWKS jose.JSONWebKeySet
	if err := json.Unmarshal(jwksJSON, &parsedJWKS); err != nil {
		t.Fatalf("unmarshal public JWKS: %v", err)
	}

	parsedJWS, err := jose.ParseSigned(compact)
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}
	matched := parsedJWKS.Key(parsedJWS.Signatures[0].Header.KeyID)
	if len(matched) != 1 {
		t.Fatalf("expected 1 matching key in published JWKS, got %d", len(matched))
	}
	verified, err := parsedJWS.Verify(matched[0].Key)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if string(verified) != string(payload) {
		t.Fatalf("verified payload mismatch: got %q, want %q", verified, payload)
	}

	// Second GetKeySet hits both the KMS and fallback caches without calling KMS or SQL again.
	if _, err := mgr.GetKeySet(ctx, "hydra.openid.id-token"); err != nil {
		t.Fatalf("second GetKeySet: %v", err)
	}
	if kmsClient.getPublicCalls.Load() != 2 {
		t.Fatalf("expected 2 total GetPublicKey calls (cached), got %d", kmsClient.getPublicCalls.Load())
	}
	if fallback.getKeySetCalls.Load() != 1 {
		t.Fatalf("expected 1 total fallback GetKeySet call (cached), got %d", fallback.getKeySetCalls.Load())
	}
	// Mutating KMS keys fails; deleting a retired legacy SQL key still works.
	if err := mgr.DeleteKey(ctx, "hydra.openid.id-token", "11111111-2222-3333-4444-555555555555"); !errors.Is(err, managedErr) {
		t.Fatalf("expected managedErr deleting KMS key, got %v", err)
	}
	if err := mgr.DeleteKey(ctx, "hydra.openid.id-token", "legacy-sql-kid"); err != nil {
		t.Fatalf("expected deleting retired SQL key to succeed, got %v", err)
	}
	ksAfter, err := mgr.GetKeySet(ctx, "hydra.openid.id-token")
	if err != nil {
		t.Fatalf("GetKeySet after SQL delete: %v", err)
	}
	if len(ksAfter.Keys) != 2 {
		t.Fatalf("expected 2 keys after deleting legacy SQL key, got %d", len(ksAfter.Keys))
	}
}

func TestUnmanagedSetDelegatesToFallback(t *testing.T) {
	t.Parallel()

	kmsClient := &fakeKMS{keys: map[string]*rsa.PrivateKey{}}
	fallback := &fakeFallback{
		sets: map[string]*jose.JSONWebKeySet{
			"other.set": {
				Keys: []jose.JSONWebKey{{KeyID: "other-1"}},
			},
		},
	}

	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {"arn:aws:kms:us-east-2:123456789012:key/unused"},
	}, fallback, Options{
		IsNotFound: func(err error) bool { return errors.Is(err, errNotFound) },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ks, err := mgr.GetKeySet(context.Background(), "other.set")
	if err != nil {
		t.Fatalf("GetKeySet(other.set): %v", err)
	}
	if len(ks.Keys) != 1 || ks.Keys[0].KeyID != "other-1" {
		t.Fatalf("unexpected keys for unmanaged set: %+v", ks.Keys)
	}
	if kmsClient.getPublicCalls.Load() != 0 {
		t.Fatalf("unmanaged set should not call KMS, got %d calls", kmsClient.getPublicCalls.Load())
	}
}

func TestFreshDBFallbackNotFound(t *testing.T) {
	t.Parallel()

	arn := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	kmsClient := &fakeKMS{keys: map[string]*rsa.PrivateKey{arn: mustRSAKey(t)}}
	fallback := &fakeFallback{sets: map[string]*jose.JSONWebKeySet{}}

	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {arn},
	}, fallback, Options{
		IsNotFound: func(err error) bool { return errors.Is(err, errNotFound) },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ks, err := mgr.GetKeySet(context.Background(), "hydra.openid.id-token")
	if err != nil {
		t.Fatalf("GetKeySet: %v", err)
	}
	if len(ks.Keys) != 1 || ks.Keys[0].KeyID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("expected only KMS key on fresh DB, got %+v", ks.Keys)
	}
	if ks.Keys[0].IsPublic() {
		t.Fatal("active KMS key must not be public-only")
	}
}

func TestPublishOnlyMode(t *testing.T) {
	t.Parallel()

	kmsARN := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	kmsClient := &fakeKMS{keys: map[string]*rsa.PrivateKey{kmsARN: mustRSAKey(t)}}
	sqlPriv := mustRSAKey(t)
	fallback := &fakeFallback{
		sets: map[string]*jose.JSONWebKeySet{
			"hydra.openid.id-token": {
				Keys: []jose.JSONWebKey{{
					Key:       sqlPriv,
					KeyID:     "legacy-sql-kid",
					Algorithm: string(jose.RS256),
					Use:       "sig",
				}},
			},
		},
	}

	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {kmsARN},
	}, fallback, Options{
		IsNotFound:  func(err error) bool { return errors.Is(err, errNotFound) },
		PublishOnly: true,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	ks, err := mgr.GetKeySet(ctx, "hydra.openid.id-token")
	if err != nil {
		t.Fatalf("GetKeySet: %v", err)
	}
	if len(ks.Keys) != 2 {
		t.Fatalf("expected 2 keys (SQL active + KMS public), got %d", len(ks.Keys))
	}
	if ks.Keys[0].KeyID != "legacy-sql-kid" || ks.Keys[0].IsPublic() {
		t.Fatalf("expected SQL private key at index 0, got kid=%q isPublic=%v", ks.Keys[0].KeyID, ks.Keys[0].IsPublic())
	}
	if ks.Keys[1].KeyID != "11111111-2222-3333-4444-555555555555" || !ks.Keys[1].IsPublic() {
		t.Fatalf("expected KMS public key at index 1, got kid=%q isPublic=%v", ks.Keys[1].KeyID, ks.Keys[1].IsPublic())
	}

	sqlKeySet, err := mgr.GetKey(ctx, "hydra.openid.id-token", "legacy-sql-kid")
	if err != nil {
		t.Fatalf("GetKey(sql): %v", err)
	}
	if len(sqlKeySet.Keys) != 1 || sqlKeySet.Keys[0].IsPublic() {
		t.Fatalf("expected GetKey(sql) to keep private key intact, got %+v", sqlKeySet.Keys)
	}

	kmsKeySet, err := mgr.GetKey(ctx, "hydra.openid.id-token", "11111111-2222-3333-4444-555555555555")
	if err != nil {
		t.Fatalf("GetKey(kms): %v", err)
	}
	if len(kmsKeySet.Keys) != 1 || !kmsKeySet.Keys[0].IsPublic() {
		t.Fatalf("expected GetKey(kms) to be public-only in PublishOnly mode, got %+v", kmsKeySet.Keys)
	}
}

func TestWarm(t *testing.T) {
	t.Parallel()

	idARN := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	atARN := "arn:aws:kms:us-east-2:123456789012:key/22222222-3333-4444-5555-666666666666"
	kmsClient := &fakeKMS{
		keys: map[string]*rsa.PrivateKey{
			idARN: mustRSAKey(t),
			atARN: mustRSAKey(t),
		},
	}

	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token":  {idARN},
		"hydra.jwt.access-token": {atARN},
	}, nil, Options{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	kids, err := mgr.Warm(context.Background())
	if err != nil {
		t.Fatalf("Warm: %v", err)
	}
	if len(kids) != 2 || len(kids["hydra.openid.id-token"]) != 1 || kids["hydra.openid.id-token"][0] != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("unexpected Warm result for id-token: %+v", kids)
	}
	if len(kids["hydra.jwt.access-token"]) != 1 || kids["hydra.jwt.access-token"][0] != "22222222-3333-4444-5555-666666666666" {
		t.Fatalf("unexpected Warm result for access-token: %+v", kids)
	}
	if kmsClient.getPublicCalls.Load() != 2 {
		t.Fatalf("expected 2 GetPublicKey calls during Warm, got %d", kmsClient.getPublicCalls.Load())
	}

	badMgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {"arn:aws:kms:us-east-2:123456789012:key/missing"},
	}, nil, Options{})
	if err != nil {
		t.Fatalf("NewManager(bad): %v", err)
	}
	if _, err := badMgr.Warm(context.Background()); err == nil {
		t.Fatal("expected Warm to fail for missing KMS key")
	}
}

func TestGetKeyAndNotFound(t *testing.T) {
	t.Parallel()

	kmsARN := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	kmsClient := &fakeKMS{keys: map[string]*rsa.PrivateKey{kmsARN: mustRSAKey(t)}}
	fallback := &fakeFallback{
		sets: map[string]*jose.JSONWebKeySet{
			"hydra.openid.id-token": {
				Keys: []jose.JSONWebKey{{
					Key:       mustRSAKey(t),
					KeyID:     "legacy-sql-kid",
					Algorithm: string(jose.RS256),
					Use:       "sig",
				}},
			},
		},
	}

	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {kmsARN},
	}, fallback, Options{
		IsNotFound:  func(err error) bool { return errors.Is(err, errNotFound) },
		NotFoundErr: errNotFound,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	gotKMS, err := mgr.GetKey(ctx, "hydra.openid.id-token", "11111111-2222-3333-4444-555555555555")
	if err != nil {
		t.Fatalf("GetKey(kms): %v", err)
	}
	if len(gotKMS.Keys) != 1 || gotKMS.Keys[0].IsPublic() {
		t.Fatalf("expected active KMS signing key, got %+v", gotKMS.Keys)
	}

	gotSQL, err := mgr.GetKey(ctx, "hydra.openid.id-token", "legacy-sql-kid")
	if err != nil {
		t.Fatalf("GetKey(sql): %v", err)
	}
	if len(gotSQL.Keys) != 1 || !gotSQL.Keys[0].IsPublic() {
		t.Fatalf("expected SQL key stripped to public-only, got %+v", gotSQL.Keys)
	}

	if _, err := mgr.GetKey(ctx, "hydra.openid.id-token", "unknown-kid"); !errors.Is(err, errNotFound) {
		t.Fatalf("expected errNotFound with fallback, got %v", err)
	}
	if got, gotSet := fallback.getKeyCalls.Load(), fallback.getKeySetCalls.Load(); got != 0 || gotSet != 1 {
		t.Fatalf("expected lookups served from one cached set load, got GetKey=%d GetKeySet=%d", got, gotSet)
	}

	noFallbackMgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {kmsARN},
	}, nil, Options{
		NotFoundErr: errNotFound,
	})
	if err != nil {
		t.Fatalf("NewManager(noFallback): %v", err)
	}
	if _, err := noFallbackMgr.GetKey(ctx, "hydra.openid.id-token", "unknown-kid"); !errors.Is(err, errNotFound) {
		t.Fatalf("expected errNotFound with nil fallback, got %v", err)
	}
}

func TestManagedSetRejectsMutations(t *testing.T) {
	t.Parallel()

	kmsARN := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	kmsClient := &fakeKMS{keys: map[string]*rsa.PrivateKey{kmsARN: mustRSAKey(t)}}
	fallback := &fakeFallback{sets: map[string]*jose.JSONWebKeySet{}}
	managedErr := errors.New("kms managed")

	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {kmsARN},
	}, fallback, Options{
		ManagedKeyErr: managedErr,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	dummyKey := &jose.JSONWebKey{KeyID: "k1"}
	dummySet := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*dummyKey}}

	if _, err := mgr.GenerateAndPersistKeySet(ctx, "hydra.openid.id-token", "k1", "RS256", "sig"); !errors.Is(err, managedErr) {
		t.Fatalf("GenerateAndPersistKeySet(managed): got %v, want %v", err, managedErr)
	}
	if err := mgr.AddKey(ctx, "hydra.openid.id-token", dummyKey); !errors.Is(err, managedErr) {
		t.Fatalf("AddKey(managed): got %v, want %v", err, managedErr)
	}
	if err := mgr.AddKeySet(ctx, "hydra.openid.id-token", dummySet); !errors.Is(err, managedErr) {
		t.Fatalf("AddKeySet(managed): got %v, want %v", err, managedErr)
	}
	if err := mgr.UpdateKey(ctx, "hydra.openid.id-token", dummyKey); !errors.Is(err, managedErr) {
		t.Fatalf("UpdateKey(managed): got %v, want %v", err, managedErr)
	}
	if err := mgr.UpdateKeySet(ctx, "hydra.openid.id-token", dummySet); !errors.Is(err, managedErr) {
		t.Fatalf("UpdateKeySet(managed): got %v, want %v", err, managedErr)
	}
	if err := mgr.DeleteKeySet(ctx, "hydra.openid.id-token"); !errors.Is(err, managedErr) {
		t.Fatalf("DeleteKeySet(managed): got %v, want %v", err, managedErr)
	}

	if _, err := mgr.GenerateAndPersistKeySet(ctx, "other.set", "k1", "RS256", "sig"); err != nil {
		t.Fatalf("GenerateAndPersistKeySet(unmanaged): %v", err)
	}
	if err := mgr.AddKey(ctx, "other.set", dummyKey); err != nil {
		t.Fatalf("AddKey(unmanaged): %v", err)
	}
	if err := mgr.AddKeySet(ctx, "other.set", dummySet); err != nil {
		t.Fatalf("AddKeySet(unmanaged): %v", err)
	}
	if err := mgr.UpdateKey(ctx, "other.set", dummyKey); err != nil {
		t.Fatalf("UpdateKey(unmanaged): %v", err)
	}
	if err := mgr.UpdateKeySet(ctx, "other.set", dummySet); err != nil {
		t.Fatalf("UpdateKeySet(unmanaged): %v", err)
	}
	if err := mgr.DeleteKeySet(ctx, "other.set"); err != nil {
		t.Fatalf("DeleteKeySet(unmanaged): %v", err)
	}
}

func TestRSATMSSignerErrors(t *testing.T) {
	t.Parallel()

	priv := mustRSAKey(t)
	kmsClient := &fakeKMS{keys: map[string]*rsa.PrivateKey{}}
	s := &rsaKMSSigner{
		client: kmsClient,
		keyID:  "arn:aws:kms:us-east-2:123456789012:key/missing",
		pub:    &priv.PublicKey,
	}
	digest := sha256.Sum256([]byte("payload"))

	if _, err := s.Sign(nil, digest[:], nil); err == nil {
		t.Fatal("expected error for nil SignerOpts")
	}
	if _, err := s.Sign(nil, digest[:], crypto.SHA512); err == nil {
		t.Fatal("expected error for non-SHA256 SignerOpts")
	}
	if _, err := s.Sign(nil, []byte("short"), crypto.SHA256); err == nil {
		t.Fatal("expected error for wrong digest length")
	}
	if _, err := s.Sign(nil, digest[:], crypto.SHA256); err == nil {
		t.Fatal("expected KMS Sign error to propagate")
	}
}

func TestConcurrentLoadKeys(t *testing.T) {
	t.Parallel()

	arn1 := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	arn2 := "arn:aws:kms:us-east-2:123456789012:key/22222222-3333-4444-5555-666666666666"
	keyIDs := []string{arn1, arn2}
	kmsClient := &fakeKMS{
		keys: map[string]*rsa.PrivateKey{
			arn1: mustRSAKey(t),
			arn2: mustRSAKey(t),
		},
	}

	mgr, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": keyIDs,
	}, nil, Options{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ks, err := mgr.GetKeySet(context.Background(), "hydra.openid.id-token")
			if err != nil {
				errs <- err
				return
			}
			if len(ks.Keys) != len(keyIDs) {
				errs <- errors.New("unexpected key count")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent GetKeySet failed: %v", err)
	}
	if got := kmsClient.getPublicCalls.Load(); got != int32(len(keyIDs)) {
		t.Fatalf("expected %d GetPublicKey calls, got %d", len(keyIDs), got)
	}
}

func TestKeyRotationTwoKMSKeys(t *testing.T) {
	t.Parallel()

	arn1 := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	arn2 := "arn:aws:kms:us-east-2:123456789012:key/22222222-3333-4444-5555-666666666666"
	kmsClient := &fakeKMS{
		keys: map[string]*rsa.PrivateKey{
			arn1: mustRSAKey(t),
			arn2: mustRSAKey(t),
		},
	}

	signJWT := func(t *testing.T, k jose.JSONWebKey, payload string) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{
			Algorithm: jose.RS256,
			Key:       k.Key,
		}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", k.KeyID))
		if err != nil {
			t.Fatalf("jose.NewSigner: %v", err)
		}
		obj, err := signer.Sign([]byte(payload))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		compact, err := obj.CompactSerialize()
		if err != nil {
			t.Fatalf("CompactSerialize: %v", err)
		}
		return compact
	}

	ctx := context.Background()
	mgr1, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {arn1, arn2},
	}, nil, Options{})
	if err != nil {
		t.Fatalf("NewManager(1): %v", err)
	}
	ks1, err := mgr1.GetKeySet(ctx, "hydra.openid.id-token")
	if err != nil {
		t.Fatalf("GetKeySet(1): %v", err)
	}
	if ks1.Keys[0].IsPublic() || !ks1.Keys[1].IsPublic() {
		t.Fatalf("expected index 0 active and index 1 public-only, got %v / %v", ks1.Keys[0].IsPublic(), ks1.Keys[1].IsPublic())
	}
	tok1 := signJWT(t, ks1.Keys[0], `{"sub":"before-rotation"}`)

	mgr2, err := NewManager(kmsClient, map[string][]string{
		"hydra.openid.id-token": {arn2, arn1},
	}, nil, Options{})
	if err != nil {
		t.Fatalf("NewManager(2): %v", err)
	}
	ks2, err := mgr2.GetKeySet(ctx, "hydra.openid.id-token")
	if err != nil {
		t.Fatalf("GetKeySet(2): %v", err)
	}
	if ks2.Keys[0].IsPublic() || ks2.Keys[0].KeyID != "22222222-3333-4444-5555-666666666666" {
		t.Fatalf("expected key2 active at index 0 after rotation, got kid=%q isPublic=%v", ks2.Keys[0].KeyID, ks2.Keys[0].IsPublic())
	}
	if !ks2.Keys[1].IsPublic() || ks2.Keys[1].KeyID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("expected key1 public-only at index 1 after rotation, got kid=%q isPublic=%v", ks2.Keys[1].KeyID, ks2.Keys[1].IsPublic())
	}
	tok2 := signJWT(t, ks2.Keys[0], `{"sub":"after-rotation"}`)

	pubSet := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, len(ks2.Keys))}
	for i, k := range ks2.Keys {
		pubSet.Keys[i] = toPublicJWK(k)
	}
	for _, tc := range []struct {
		token string
		want  string
	}{
		{tok1, `{"sub":"before-rotation"}`},
		{tok2, `{"sub":"after-rotation"}`},
	} {
		parsed, err := jose.ParseSigned(tc.token)
		if err != nil {
			t.Fatalf("ParseSigned: %v", err)
		}
		matched := pubSet.Key(parsed.Signatures[0].Header.KeyID)
		if len(matched) != 1 {
			t.Fatalf("expected 1 key for kid %q, got %d", parsed.Signatures[0].Header.KeyID, len(matched))
		}
		got, err := parsed.Verify(matched[0].Key)
		if err != nil {
			t.Fatalf("Verify(%q): %v", tc.want, err)
		}
		if string(got) != tc.want {
			t.Fatalf("verified payload mismatch: got %q, want %q", got, tc.want)
		}
	}
}

// A fresh database has no SQL key yet. In publish-only mode SQL is still the
// signer, so Hydra must be able to generate one through the manager.
func TestPublishOnlyFreshDBGeneratesSQLKey(t *testing.T) {
	t.Parallel()

	const set = "hydra.openid.id-token"
	kmsARN := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	fallback := &fakeFallback{sets: map[string]*jose.JSONWebKeySet{}, generate: mustRSAKey(t)}
	mgr, err := NewManager(
		&fakeKMS{keys: map[string]*rsa.PrivateKey{kmsARN: mustRSAKey(t)}},
		map[string][]string{set: {kmsARN}},
		fallback,
		Options{IsNotFound: func(err error) bool { return errors.Is(err, errNotFound) }, PublishOnly: true},
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	if _, err := mgr.Warm(ctx); err != nil {
		t.Fatalf("Warm: %v", err)
	}
	generated, err := mgr.GenerateAndPersistKeySet(ctx, set, "", "RS256", "sig")
	if err != nil {
		t.Fatalf("GenerateAndPersistKeySet in publish-only mode: %v", err)
	}
	if len(generated.Keys) != 1 || generated.Keys[0].IsPublic() {
		t.Fatalf("expected one generated private SQL key, got %+v", generated.Keys)
	}

	ks, err := mgr.GetKeySet(ctx, set)
	if err != nil {
		t.Fatalf("GetKeySet: %v", err)
	}
	if len(ks.Keys) != 2 || ks.Keys[0].KeyID != "generated-sql-kid" || ks.Keys[0].IsPublic() {
		t.Fatalf("expected generated SQL signer first then the KMS public key, got %d keys, first kid=%q", len(ks.Keys), ks.Keys[0].KeyID)
	}
}
