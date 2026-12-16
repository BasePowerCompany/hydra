// Package kmsjwk implements Ory Hydra's jwk.Manager interface backed by AWS KMS
// asymmetric signing keys. Private key material never leaves KMS: signing goes
// through kms:Sign via go-jose's cryptosigner.Opaque, and public keys are
// fetched once via kms:GetPublicKey and cached in memory.
package kmsjwk

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/go-jose/go-jose/v3"
	"github.com/go-jose/go-jose/v3/cryptosigner"
)

const signTimeout = 10 * time.Second

// KMSAPI is the subset of the AWS KMS client used by Manager.
type KMSAPI interface {
	GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, params *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error)
}

// FallbackManager matches Ory Hydra's jwk.Manager interface without importing
// github.com/ory/hydra/v2, so this package can be unit-tested in isolation and
// overlaid directly into the upstream Hydra build.
type FallbackManager interface {
	GenerateAndPersistKeySet(ctx context.Context, set, kid, alg, use string) (*jose.JSONWebKeySet, error)
	AddKey(ctx context.Context, set string, key *jose.JSONWebKey) error
	AddKeySet(ctx context.Context, set string, keys *jose.JSONWebKeySet) error
	UpdateKey(ctx context.Context, set string, key *jose.JSONWebKey) error
	UpdateKeySet(ctx context.Context, set string, keys *jose.JSONWebKeySet) error
	GetKey(ctx context.Context, set, kid string) (*jose.JSONWebKeySet, error)
	GetKeySet(ctx context.Context, set string) (*jose.JSONWebKeySet, error)
	DeleteKey(ctx context.Context, set, kid string) error
	DeleteKeySet(ctx context.Context, set string) error
}

// Options configures Manager behavior.
type Options struct {
	// IsNotFound reports whether an error from Fallback indicates a missing key/set.
	IsNotFound func(error) bool
	// ManagedKeyErr is returned when a caller attempts to mutate a KMS-managed key.
	ManagedKeyErr error
	// NotFoundErr is returned when a key is not found and no Fallback is configured.
	NotFoundErr error
	// PublishOnly publishes KMS keys as public-only in JWKS while keeping
	// fallback SQL keys as active signers with private material intact.
	PublishOnly bool
}

// Manager serves KMS-backed signing keys for configured JWK sets and delegates
// all other sets to Fallback.
type Manager struct {
	client        KMSAPI
	keySets       map[string][]string
	fallback      FallbackManager
	isNotFound    func(error) bool
	managedKeyErr error
	notFoundErr   error
	publishOnly   bool

	mu             sync.RWMutex
	cached         map[string][]jose.JSONWebKey
	cachedFallback map[string][]jose.JSONWebKey
}

// NewManager constructs a KMS-backed JWK manager. keySets maps JWK set names
// (e.g. "hydra.openid.id-token", "hydra.jwt.access-token") to ordered KMS key
// ARNs/IDs/aliases: index 0 is the active signing key, and subsequent entries
// are published as public verification keys for rotation.
func NewManager(client KMSAPI, keySets map[string][]string, fallback FallbackManager, opts Options) (*Manager, error) {
	cleaned := make(map[string][]string, len(keySets))
	for set, rawIDs := range keySets {
		set = strings.TrimSpace(set)
		if set == "" {
			continue
		}
		var ids []string
		for _, id := range rawIDs {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			cleaned[set] = ids
		}
	}
	if len(cleaned) == 0 {
		return nil, errors.New("kmsjwk: at least one managed set with a KMS key ID is required")
	}

	managedErr := opts.ManagedKeyErr
	if managedErr == nil {
		managedErr = errors.New("cannot mutate KMS-managed key set")
	}

	notFoundErr := opts.NotFoundErr
	if notFoundErr == nil {
		notFoundErr = errors.New("kmsjwk: key not found")
	}

	isNotFound := opts.IsNotFound
	if isNotFound == nil {
		isNotFound = func(error) bool { return false }
	}

	return &Manager{
		client:         client,
		keySets:        cleaned,
		fallback:       fallback,
		isNotFound:     isNotFound,
		managedKeyErr:  managedErr,
		notFoundErr:    notFoundErr,
		publishOnly:    opts.PublishOnly,
		cached:         make(map[string][]jose.JSONWebKey, len(cleaned)),
		cachedFallback: make(map[string][]jose.JSONWebKey, len(cleaned)),
	}, nil
}

func (m *Manager) isManaged(set string) bool {
	_, ok := m.keySets[set]
	return ok
}

func (m *Manager) loadKeys(ctx context.Context, set string) ([]jose.JSONWebKey, error) {
	m.mu.RLock()
	if keys, ok := m.cached[set]; ok {
		m.mu.RUnlock()
		return keys, nil
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if keys, ok := m.cached[set]; ok {
		return keys, nil
	}

	keyIDs := m.keySets[set]
	keys := make([]jose.JSONWebKey, 0, len(keyIDs))
	for i, keyID := range keyIDs {
		out, err := m.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: aws.String(keyID),
		})
		if err != nil {
			return nil, fmt.Errorf("kmsjwk: GetPublicKey(%q): %w", keyID, err)
		}
		pub, err := x509.ParsePKIXPublicKey(out.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("kmsjwk: parse public key for %q: %w", keyID, err)
		}

		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("kmsjwk: unsupported public key type %T for %q (expected *rsa.PublicKey)", pub, keyID)
		}

		resolvedARN := keyID
		if out.KeyId != nil && *out.KeyId != "" {
			resolvedARN = *out.KeyId
		}
		kid := kidFromKeyID(resolvedARN)

		var jwkKey any = rsaPub
		if i == 0 && !m.publishOnly {
			jwkKey = cryptosigner.Opaque(&rsaKMSSigner{
				client: m.client,
				keyID:  resolvedARN,
				pub:    rsaPub,
			})
		}

		keys = append(keys, jose.JSONWebKey{
			Key:                         jwkKey,
			KeyID:                       kid,
			Algorithm:                   string(jose.RS256),
			Use:                         "sig",
			Certificates:                []*x509.Certificate{},
			CertificateThumbprintSHA1:   []uint8{},
			CertificateThumbprintSHA256: []uint8{},
		})
	}

	m.cached[set] = keys
	return keys, nil
}

// loadFallback caches legacy SQL keys for a managed set so GetKeySet never hits
// Postgres on the hot path. Querying Postgres inside Hydra's per-set jwk.getLock
// mutex during /oauth2/token deadlocks the DB connection pool once concurrency
// reaches max_conns.
func (m *Manager) loadFallback(ctx context.Context, set string) ([]jose.JSONWebKey, error) {
	if m.fallback == nil {
		return nil, nil
	}

	m.mu.RLock()
	if keys, ok := m.cachedFallback[set]; ok {
		m.mu.RUnlock()
		return keys, nil
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if keys, ok := m.cachedFallback[set]; ok {
		return keys, nil
	}

	sqlSet, err := m.fallback.GetKeySet(ctx, set)
	if err != nil {
		if m.isNotFound(err) {
			m.cachedFallback[set] = []jose.JSONWebKey{}
			return m.cachedFallback[set], nil
		}
		return nil, err
	}

	var keys []jose.JSONWebKey
	if sqlSet != nil {
		keys = make([]jose.JSONWebKey, len(sqlSet.Keys))
		for i, k := range sqlSet.Keys {
			if m.publishOnly {
				keys[i] = k
			} else {
				keys[i] = toPublicJWK(k)
			}
		}
	}
	m.cachedFallback[set] = keys
	return keys, nil
}

// Warm preloads public keys for every configured KMS key set and returns
// the resolved key IDs per set.
func (m *Manager) Warm(ctx context.Context) (map[string][]string, error) {
	kidsBySet := make(map[string][]string, len(m.keySets))
	for set := range m.keySets {
		keys, err := m.loadKeys(ctx, set)
		if err != nil {
			return nil, err
		}
		if _, err := m.loadFallback(ctx, set); err != nil {
			return nil, err
		}
		kids := make([]string, len(keys))
		for i, k := range keys {
			kids[i] = k.KeyID
		}
		kidsBySet[set] = kids
	}
	return kidsBySet, nil
}

func kidFromKeyID(keyID string) string {
	if idx := strings.LastIndex(keyID, "/"); idx >= 0 && idx+1 < len(keyID) {
		return keyID[idx+1:]
	}
	return keyID
}

// toPublicJWK strips private or opaque signing material, matching ory/x/josex.ToPublicKey.
func toPublicJWK(k jose.JSONWebKey) jose.JSONWebKey {
	if s, ok := k.Key.(jose.OpaqueSigner); ok {
		pub := k
		pub.Key = s.Public().Key
		return pub
	}
	return k.Public()
}

func (m *Manager) GetKeySet(ctx context.Context, set string) (*jose.JSONWebKeySet, error) {
	if !m.isManaged(set) {
		return m.fallback.GetKeySet(ctx, set)
	}

	kmsKeys, err := m.loadKeys(ctx, set)
	if err != nil {
		return nil, err
	}

	sqlKeys, err := m.loadFallback(ctx, set)
	if err != nil {
		return nil, err
	}

	if m.publishOnly {
		result := make([]jose.JSONWebKey, 0, len(sqlKeys)+len(kmsKeys))
		seen := make(map[string]struct{}, len(sqlKeys)+len(kmsKeys))
		for _, k := range sqlKeys {
			result = append(result, k)
			seen[k.KeyID] = struct{}{}
		}
		for _, k := range kmsKeys {
			if _, dup := seen[k.KeyID]; dup {
				continue
			}
			result = append(result, k)
		}
		return &jose.JSONWebKeySet{Keys: result}, nil
	}

	result := make([]jose.JSONWebKey, 0, len(kmsKeys)+len(sqlKeys))
	seen := make(map[string]struct{}, len(kmsKeys))
	for _, k := range kmsKeys {
		result = append(result, k)
		seen[k.KeyID] = struct{}{}
	}
	for _, k := range sqlKeys {
		if _, dup := seen[k.KeyID]; dup {
			continue
		}
		result = append(result, k)
	}

	return &jose.JSONWebKeySet{Keys: result}, nil
}

func (m *Manager) GetKey(ctx context.Context, set, kid string) (*jose.JSONWebKeySet, error) {
	if !m.isManaged(set) {
		return m.fallback.GetKey(ctx, set, kid)
	}

	kmsKeys, err := m.loadKeys(ctx, set)
	if err != nil {
		return nil, err
	}
	for _, k := range kmsKeys {
		if k.KeyID == kid {
			return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k}}, nil
		}
	}
	if m.fallback != nil {
		sqlSet, err := m.fallback.GetKey(ctx, set, kid)
		if err != nil {
			return nil, err
		}
		if m.publishOnly {
			return sqlSet, nil
		}
		pubKeys := make([]jose.JSONWebKey, len(sqlSet.Keys))
		for i, k := range sqlSet.Keys {
			pubKeys[i] = toPublicJWK(k)
		}
		return &jose.JSONWebKeySet{Keys: pubKeys}, nil
	}
	return nil, m.notFoundErr
}

// mutate runs a write against the SQL fallback. In publish-only mode SQL still
// owns signing for managed sets (a fresh database must be able to generate its
// key), so writes pass through there too.
func (m *Manager) mutate(set string, write func() error) error {
	if !m.isManaged(set) {
		return write()
	}
	if !m.publishOnly {
		return m.managedKeyErr
	}
	err := write()
	m.mu.Lock()
	delete(m.cachedFallback, set)
	m.mu.Unlock()
	return err
}

func (m *Manager) GenerateAndPersistKeySet(ctx context.Context, set, kid, alg, use string) (keys *jose.JSONWebKeySet, err error) {
	err = m.mutate(set, func() (err error) {
		keys, err = m.fallback.GenerateAndPersistKeySet(ctx, set, kid, alg, use)
		return err
	})
	return keys, err
}

func (m *Manager) AddKey(ctx context.Context, set string, key *jose.JSONWebKey) error {
	return m.mutate(set, func() error { return m.fallback.AddKey(ctx, set, key) })
}

func (m *Manager) AddKeySet(ctx context.Context, set string, keys *jose.JSONWebKeySet) error {
	return m.mutate(set, func() error { return m.fallback.AddKeySet(ctx, set, keys) })
}

func (m *Manager) UpdateKey(ctx context.Context, set string, key *jose.JSONWebKey) error {
	return m.mutate(set, func() error { return m.fallback.UpdateKey(ctx, set, key) })
}

func (m *Manager) UpdateKeySet(ctx context.Context, set string, keys *jose.JSONWebKeySet) error {
	return m.mutate(set, func() error { return m.fallback.UpdateKeySet(ctx, set, keys) })
}

func (m *Manager) DeleteKey(ctx context.Context, set, kid string) error {
	if !m.isManaged(set) {
		return m.fallback.DeleteKey(ctx, set, kid)
	}
	kmsKeys, err := m.loadKeys(ctx, set)
	if err != nil {
		return err
	}
	for _, k := range kmsKeys {
		if k.KeyID == kid {
			return m.managedKeyErr
		}
	}
	// Allow deleting retired SQL keys from the set after cutover.
	if m.fallback != nil {
		if err := m.fallback.DeleteKey(ctx, set, kid); err != nil {
			return err
		}
		m.mu.Lock()
		delete(m.cachedFallback, set)
		m.mu.Unlock()
		return nil
	}
	return m.managedKeyErr
}

func (m *Manager) DeleteKeySet(ctx context.Context, set string) error {
	return m.mutate(set, func() error { return m.fallback.DeleteKeySet(ctx, set) })
}

type rsaKMSSigner struct {
	client KMSAPI
	keyID  string
	pub    *rsa.PublicKey
}

func (s *rsaKMSSigner) Public() crypto.PublicKey {
	return s.pub
}

func (s *rsaKMSSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("kmsjwk: unsupported hash %v (expected SHA-256)", opts)
	}
	if len(digest) != crypto.SHA256.Size() {
		return nil, fmt.Errorf("kmsjwk: expected %d-byte SHA-256 digest, got %d", crypto.SHA256.Size(), len(digest))
	}

	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()

	out, err := s.client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha256,
	})
	if err != nil {
		return nil, fmt.Errorf("kmsjwk: kms.Sign(%q): %w", s.keyID, err)
	}
	return out.Signature, nil
}
