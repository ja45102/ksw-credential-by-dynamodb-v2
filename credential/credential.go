// Package credential reads credential documents from a DynamoDB table (named by
// the TABLE_NAME environment variable) by partition key, and decrypts each
// credential with a Google Cloud KMS key (RawDecrypt, AES-256-GCM, with the
// item's key as additional authenticated data). It's the encrypted counterpart
// of github.com/ja45102/ksw-credential-by-dynamodb.
//
// The credential is returned only when the item is enabled; a missing or
// disabled credential, or one without a credential attribute, is reported as
// ErrNotFound. A malformed item, a failed integrity check, or a keyVersion that
// isn't a version of an allowed KMS key is reported as ErrDecryption.
//
// Each read is also a "touch": it records the access time and, when an enabled
// credential is decrypted, also records the last-used time and increments a
// usage counter.
//
// When the DECRYPT_CACHE_TTL_SECONDS environment variable is set, a credential
// decrypted by Cloud KMS is kept in the process's memory and reused, without
// calling KMS, for up to that many seconds. Every Get still reads the item,
// checks it and records the access and use, and Result.FromCache tells the
// caller whether the credential came from the cache or from KMS.
package credential

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// version is the semantic version of this library.
const version = "1.2.0"

// maxDecryptCacheTTLSeconds is the longest DECRYPT_CACHE_TTL_SECONDS accepted.
// A disabled KMS key version, or a revoked decrypt permission, can go unnoticed
// for up to the TTL in a process that holds a cached credential, so it's kept
// short.
const maxDecryptCacheTTLSeconds = 600

// timeLayout is RFC3339 with millisecond precision, in UTC.
const timeLayout = "2006-01-02T15:04:05.000Z07:00"

// Encryption format version 1: base64(IV || ciphertext || tag), produced by
// Cloud KMS RawEncrypt (AES-256-GCM) with the item's key as additional
// authenticated data.
const (
	supportedEncryptionFormatVersion = "1"
	ivLength                         = 12
	tagLength                        = 16
)

var (
	// cryptoKeyNamePattern matches a CryptoKey resource name.
	cryptoKeyNamePattern = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$`)
	// cryptoKeyVersionNamePattern splits a CryptoKeyVersion resource name into
	// its CryptoKey and version id.
	cryptoKeyVersionNamePattern = regexp.MustCompile(`^(.+)/cryptoKeyVersions/[^/]+$`)

	castagnoli = crc32.MakeTable(crc32.Castagnoli)
)

// ErrNotFound is returned when no item exists for the given partition key,
// when the item is disabled or has no credential, or when the item is
// disabled or deleted while its credential is being decrypted.
var ErrNotFound = errors.New("credential not found")

// ErrDecryption is returned (wrapped, so use errors.Is) when a stored
// credential can't be decrypted: the item is malformed, its keyVersion isn't a
// version of an allowed KMS key, the KMS request or response fails an
// integrity check, or the plaintext isn't valid UTF-8. Errors returned by Cloud
// KMS itself are wrapped as they are, not as ErrDecryption.
var ErrDecryption = errors.New("credential decryption failed")

// Result is what Get returns for a credential it can return.
type Result struct {
	// Plaintext is the decrypted credential. It's empty when Get returns an
	// error.
	Plaintext string
	// FromCache is true only when Plaintext was taken from the decrypt cache
	// without calling Cloud KMS. It's false when KMS decrypted the credential,
	// whenever the cache is off, and whenever Get returns an error.
	FromCache bool
}

// clockReading holds both clocks the decrypt cache measures its TTL with. mono
// (monotonic) isn't changed by setting the system clock, but on Linux and
// macOS it stops while the machine is suspended. wall keeps counting through a
// suspend, but can be set back. A cache entry expires as soon as either clock
// says the TTL has passed, so neither a suspend nor setting the clock back can
// make it outlive the TTL.
//
// A paused VM is different: both of its clocks can stop during the pause, and
// its wall clock stays behind after it resumes until it's resynced (e.g. by
// NTP or the guest agent). Until then, an entry can outlive the TTL by up to
// the length of the pause.
type clockReading struct {
	mono time.Duration
	wall time.Time
}

// processStart is the origin of clockReading.mono.
var processStart = time.Now()

// readClocks reads both clocks. A var so tests can move the clocks separately.
var readClocks = func() clockReading {
	now := time.Now()
	return clockReading{
		mono: now.Sub(processStart), // uses the monotonic readings
		wall: now.Round(0),          // strips the monotonic reading
	}
}

// cacheEntry is a credential decrypted by Cloud KMS, with the item's
// keyVersion and credential (the base64 ciphertext) it was decrypted from, and
// when it expires on each clock.
type cacheEntry struct {
	keyVersion string
	credential string
	plaintext  string
	monoExpiry time.Duration
	wallExpiry time.Time
}

func (e cacheEntry) expired(now clockReading) bool {
	return now.mono >= e.monoExpiry || !now.wall.Before(e.wallExpiry)
}

// dynamoAPI is the subset of the DynamoDB client used by store. It lets tests
// inject a fake; the concrete *dynamodb.Client satisfies it.
type dynamoAPI interface {
	GetItem(ctx context.Context, in *dynamodb.GetItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	UpdateItem(ctx context.Context, in *dynamodb.UpdateItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
}

// kmsAPI is the subset of the Cloud KMS client used by store. It lets tests
// inject a fake; the concrete *kms.KeyManagementClient satisfies it.
type kmsAPI interface {
	RawDecrypt(ctx context.Context, req *kmspb.RawDecryptRequest, opts ...gax.CallOption) (*kmspb.RawDecryptResponse, error)
}

// store reads and decrypts credentials from a single DynamoDB table.
type store struct {
	client    dynamoAPI
	kmsClient kmsAPI
	tableName string
	// allowedKMSKeyNames holds the CryptoKeys whose versions may decrypt
	// credentials.
	allowedKMSKeyNames map[string]struct{}

	// decryptCacheTTL is how long a credential decrypted by KMS is reused; 0
	// turns the cache off. decryptCache maps a key to its entry, and is held
	// only in this store's memory.
	decryptCacheTTL time.Duration
	cacheMu         sync.Mutex
	decryptCache    map[string]cacheEntry
}

var (
	storeMu      sync.Mutex
	defaultStore *store
	storeErr     error
	storeErrAt   time.Time

	// storeRetryBackoff is how long a failed store build is cached before the
	// next Get call is allowed to retry it. A var so tests can shrink it.
	storeRetryBackoff = 30 * time.Second
)

// Get looks up the credential for key and decrypts it with Cloud KMS. It
// returns the plaintext only when the item is enabled and has a credential;
// otherwise it returns ErrNotFound. A credential that can't be decrypted is
// reported as ErrDecryption, or as the Cloud KMS error. Result.FromCache
// reports whether the plaintext came from the decrypt cache instead of KMS.
//
// The item is read with a strongly consistent read. Each call sets
// lastAccessedAt to the current time; when the credential is decrypted (or
// taken from the cache) and the item is still enabled, it also sets lastUsedAt
// and increments usageCounter.
//
// The clients are built once, on the first successful call, from the
// AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION, TABLE_NAME,
// GCP_SERVICE_ACCOUNT_KEY, and ALLOWED_KMS_KEY_NAMES environment variables,
// and the optional DECRYPT_CACHE_TTL_SECONDS; Get returns an error if any of
// them is unset (except the optional one) or invalid. A failed build is cached
// for storeRetryBackoff before a later call retries it.
func Get(ctx context.Context, key string) (Result, error) {
	s, err := getDefaultStore(ctx)
	if err != nil {
		return Result{}, err
	}
	return s.get(ctx, key)
}

// DecryptItem decrypts the credential in item, a credential item as DynamoDB
// represents it, with the same checks Get makes, but without reading or
// writing the table: it doesn't record the access or count a use. It's meant
// for programs that write or migrate items, to check that an item decrypts
// before it's stored. Programs that read credentials should call Get, so every
// use is counted.
//
// item must hold key as its S attribute "key", because key is the additional
// authenticated data: an item stored under a different key couldn't be
// decrypted there. DecryptItem returns ErrNotFound if the item is disabled or
// has no credential, ErrDecryption if it's malformed, holds a different key,
// fails an integrity check or its keyVersion isn't a version of a key in
// ALLOWED_KMS_KEY_NAMES, and Cloud KMS errors wrapped as they are.
//
// It shares Get's clients and configuration, so it needs the same environment
// variables, TABLE_NAME included, although it doesn't use the table. It
// always calls Cloud KMS: it neither uses nor fills the decrypt cache.
func DecryptItem(ctx context.Context, key string, item map[string]types.AttributeValue) (string, error) {
	s, err := getDefaultStore(ctx)
	if err != nil {
		return "", err
	}
	return s.decryptItem(ctx, key, item)
}

// getDefaultStore returns the shared store, building it on first use. Unlike
// sync.Once, a failed build isn't cached forever: it's cached for
// storeRetryBackoff so a persistent misconfiguration still fails fast
// instead of re-running newStore on every call, but a transient error (e.g.
// a network blip while loading AWS config) doesn't permanently wedge Get for
// the rest of the process either.
func getDefaultStore(ctx context.Context) (*store, error) {
	storeMu.Lock()
	defer storeMu.Unlock()
	if defaultStore != nil {
		return defaultStore, nil
	}
	if storeErr != nil && time.Since(storeErrAt) < storeRetryBackoff {
		return nil, storeErr
	}
	s, err := newStore(ctx)
	if err != nil {
		storeErr, storeErrAt = err, time.Now()
		return nil, err
	}
	defaultStore, storeErr = s, nil
	return defaultStore, nil
}

// newStore builds a store from explicit environment variables:
// AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION, TABLE_NAME (the
// DynamoDB table to read from), GCP_SERVICE_ACCOUNT_KEY (the Google Cloud
// service account key JSON itself, not a file path), and ALLOWED_KMS_KEY_NAMES
// (comma-separated CryptoKey resource names), and the optional
// DECRYPT_CACHE_TTL_SECONDS (see parseDecryptCacheTTL). It returns an error,
// without building any client, if any of them is unset (except the optional
// one) or invalid.
func newStore(ctx context.Context) (*store, error) {
	accessKeyID := os.Getenv("AWS_ACCESS_KEY_ID")
	secretAccessKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	region := os.Getenv("AWS_REGION")
	table := os.Getenv("TABLE_NAME")
	serviceAccountKey := os.Getenv("GCP_SERVICE_ACCOUNT_KEY")
	allowedKeyNames := os.Getenv("ALLOWED_KMS_KEY_NAMES")

	switch {
	case accessKeyID == "":
		return nil, errors.New("AWS_ACCESS_KEY_ID is not set")
	case secretAccessKey == "":
		return nil, errors.New("AWS_SECRET_ACCESS_KEY is not set")
	case region == "":
		return nil, errors.New("AWS_REGION is not set")
	case table == "":
		return nil, errors.New("TABLE_NAME is not set")
	case serviceAccountKey == "":
		return nil, errors.New("GCP_SERVICE_ACCOUNT_KEY is not set")
	case allowedKeyNames == "":
		return nil, errors.New("ALLOWED_KMS_KEY_NAMES is not set")
	}

	allowed, err := parseAllowedKMSKeyNames(allowedKeyNames)
	if err != nil {
		return nil, err
	}
	cacheTTL, err := parseDecryptCacheTTL(os.Getenv("DECRYPT_CACHE_TTL_SECONDS"))
	if err != nil {
		return nil, err
	}
	var keyObject map[string]any
	if err := json.Unmarshal([]byte(serviceAccountKey), &keyObject); err != nil {
		return nil, errors.New("GCP_SERVICE_ACCOUNT_KEY must hold the service account key JSON object itself, not a file path")
	}

	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
		config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(accessKeyID, secretAccessKey, ""),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}
	kmsClient, err := kms.NewKeyManagementClient(ctx,
		option.WithAuthCredentialsJSON(option.ServiceAccount, []byte(serviceAccountKey)),
	)
	if err != nil {
		return nil, fmt.Errorf("create kms client: %w", err)
	}
	return &store{
		client:             dynamodb.NewFromConfig(cfg),
		kmsClient:          kmsClient,
		tableName:          table,
		allowedKMSKeyNames: allowed,
		decryptCacheTTL:    cacheTTL,
	}, nil
}

// parseDecryptCacheTTL parses DECRYPT_CACHE_TTL_SECONDS. Empty (unset) turns
// the cache off and returns 0. Otherwise it must be a number of seconds,
// greater than 0 and at most maxDecryptCacheTTLSeconds.
func parseDecryptCacheTTL(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	seconds, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	// Also rejects NaN (every comparison with it is false) and +Inf.
	if err != nil || !(seconds > 0 && seconds <= maxDecryptCacheTTLSeconds) {
		return 0, fmt.Errorf("DECRYPT_CACHE_TTL_SECONDS must be a number of seconds greater than 0 and at most %d (got %q)",
			maxDecryptCacheTTLSeconds, s)
	}
	// Round up, so a TTL under a nanosecond still caches rather than being 0.
	return time.Duration(math.Ceil(seconds * float64(time.Second))), nil
}

// parseAllowedKMSKeyNames parses a comma-separated list of CryptoKey resource
// names (projects/.../locations/.../keyRings/.../cryptoKeys/...). Surrounding
// whitespace is trimmed from each entry. An empty list would reject every
// credential, so it's treated as a misconfiguration, as is any entry that
// isn't a CryptoKey resource name.
func parseAllowedKMSKeyNames(s string) (map[string]struct{}, error) {
	allowed := make(map[string]struct{})
	for _, name := range strings.Split(s, ",") {
		name = strings.TrimSpace(name)
		if !cryptoKeyNamePattern.MatchString(name) {
			return nil, fmt.Errorf("ALLOWED_KMS_KEY_NAMES entry %q is not a CryptoKey resource name "+
				"(projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey})", name)
		}
		allowed[name] = struct{}{}
	}
	if len(allowed) == 0 {
		return nil, errors.New("ALLOWED_KMS_KEY_NAMES must not be empty")
	}
	return allowed, nil
}

// get fetches and decrypts the credential identified by key. See Get.
func (s *store) get(ctx context.Context, key string) (Result, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: aws.String(s.tableName),
		Key:       keyAttr(key),
		// A strongly consistent read, so a credential that was just disabled
		// or re-encrypted isn't served from a stale replica.
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return Result{}, fmt.Errorf("get credential %q: %w", key, err)
	}
	item := out.Item
	if len(item) == 0 {
		// The item doesn't exist: there's nothing to touch lastAccessedAt on.
		s.evictCachedPlaintext(key)
		return Result{}, ErrNotFound
	}

	enabled, _, err := boolAttribute(key, item, "enabled")
	if err != nil {
		s.evictCachedPlaintext(key)
		s.touch(ctx, key, "for a malformed item")
		return Result{}, err
	}
	var credential string
	hasCredential := false
	if enabled {
		// A disabled item's credential isn't read, so its type doesn't matter.
		credential, hasCredential, err = stringAttribute(key, item, "credential")
		if err != nil {
			s.evictCachedPlaintext(key)
			s.touch(ctx, key, "for a malformed item")
			return Result{}, err
		}
	}
	if !enabled || !hasCredential {
		// Item is disabled or has no credential: record the access only.
		s.evictCachedPlaintext(key)
		s.touch(ctx, key, "for a disabled item or one without a credential")
		return Result{}, ErrNotFound
	}

	// Check the rest of the item before calling KMS, so a malformed item is
	// reported as one.
	req, err := s.buildRawDecryptRequest(key, item, credential)
	if err != nil {
		s.evictCachedPlaintext(key)
		s.touch(ctx, key, "for a malformed item")
		return Result{}, err
	}

	// Decrypt before counting usage, so a credential that can't be decrypted
	// isn't counted as used. A credential decrypted within the cache TTL, from
	// the same keyVersion and ciphertext, isn't decrypted again.
	plaintext, fromCache := s.cachedPlaintext(key, req.GetName(), credential)
	if !fromCache {
		plaintext, err = s.decrypt(ctx, key, req)
		if err != nil {
			s.evictCachedPlaintext(key)
			s.touch(ctx, key, "after a decryption failure")
			return Result{}, err
		}
		s.cachePlaintext(key, req.GetName(), credential, plaintext)
	}
	result := Result{Plaintext: plaintext, FromCache: fromCache}

	// Item is enabled and has a credential: record the access and the use.
	// The update is conditioned on the item still being enabled (which also
	// fails for a deleted item), so an item disabled or deleted since the
	// GetItem is neither counted nor returned. Any other DynamoDB failure must
	// not block retrieval, so it's logged and the credential is still returned
	// (the usage is undercounted in that case).
	now := time.Now().UTC().Format(timeLayout)
	_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           aws.String(s.tableName),
		Key:                 keyAttr(key),
		UpdateExpression:    aws.String("SET lastAccessedAt = :now, lastUsedAt = :now ADD usageCounter :one"),
		ConditionExpression: aws.String("#en = :true"),
		ExpressionAttributeNames: map[string]string{
			"#en": "enabled",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":now":  &types.AttributeValueMemberS{Value: now},
			":one":  &types.AttributeValueMemberN{Value: "1"},
			":true": &types.AttributeValueMemberBOOL{Value: true},
		},
	})
	if err == nil {
		return result, nil
	}
	if isConditionalCheckFailure(err) {
		// Disabled or deleted since the GetItem: treat it as a disabled item.
		s.evictCachedPlaintext(key)
		s.touch(ctx, key, "for an item disabled or deleted during the call")
		return Result{}, ErrNotFound
	}
	slog.WarnContext(ctx, "credential: failed to update usage, returning the credential anyway",
		"key", key, "error", err)
	return result, nil
}

// cachedPlaintext returns the cached plaintext for key, and true, if the cache
// is on and holds an unexpired entry decrypted from the same keyVersion and
// credential as the item just read. An expired entry is dropped.
func (s *store) cachedPlaintext(key, keyVersion, credential string) (string, bool) {
	if s.decryptCacheTTL <= 0 {
		return "", false
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	entry, ok := s.decryptCache[key]
	if !ok {
		return "", false
	}
	if entry.expired(readClocks()) {
		delete(s.decryptCache, key)
		return "", false
	}
	if entry.keyVersion != keyVersion || entry.credential != credential {
		return "", false
	}
	return entry.plaintext, true
}

// cachePlaintext caches a credential just decrypted by KMS, replacing any entry
// for key, if the cache is on. The entry expires decryptCacheTTL after this
// decrypt, by both clocks (see clockReading); using it doesn't extend that.
// Expired entries are dropped, so the cache holds at most one entry for each
// key used within the TTL.
func (s *store) cachePlaintext(key, keyVersion, credential, plaintext string) {
	if s.decryptCacheTTL <= 0 {
		return
	}
	now := readClocks()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	for k, entry := range s.decryptCache {
		if entry.expired(now) {
			delete(s.decryptCache, k)
		}
	}
	if s.decryptCache == nil {
		s.decryptCache = make(map[string]cacheEntry)
	}
	s.decryptCache[key] = cacheEntry{
		keyVersion: keyVersion,
		credential: credential,
		plaintext:  plaintext,
		monoExpiry: now.mono + s.decryptCacheTTL,
		wallExpiry: now.wall.Add(s.decryptCacheTTL),
	}
}

// evictCachedPlaintext drops key's cache entry, if any.
func (s *store) evictCachedPlaintext(key string) {
	if s.decryptCacheTTL <= 0 {
		return
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	delete(s.decryptCache, key)
}

// decryptItem checks and decrypts item's credential without touching the
// table. It makes get's checks in the same order. See DecryptItem.
func (s *store) decryptItem(ctx context.Context, key string, item map[string]types.AttributeValue) (string, error) {
	itemKey, hasKey, err := stringAttribute(key, item, "key")
	if err != nil {
		return "", err
	}
	if !hasKey || itemKey != key {
		return "", fmt.Errorf("%w: the item's key attribute is not %s", ErrDecryption, key)
	}

	enabled, _, err := boolAttribute(key, item, "enabled")
	if err != nil {
		return "", err
	}
	if !enabled {
		return "", ErrNotFound
	}
	credential, hasCredential, err := stringAttribute(key, item, "credential")
	if err != nil {
		return "", err
	}
	if !hasCredential {
		return "", ErrNotFound
	}

	req, err := s.buildRawDecryptRequest(key, item, credential)
	if err != nil {
		return "", err
	}
	return s.decrypt(ctx, key, req)
}

// touch updates lastAccessedAt. The update is conditioned on the item
// existing, so an item deleted since the GetItem isn't recreated holding only
// lastAccessedAt; that condition failing is silent. A DynamoDB failure while
// recording the access must not change what get returns, so any other one
// (throttling, a missing permission, a network error, a ValidationException,
// which can come from the item's data as well as from a bad request) is logged
// with reason, which says why the access is being recorded.
func (s *store) touch(ctx context.Context, key, reason string) {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           aws.String(s.tableName),
		Key:                 keyAttr(key),
		UpdateExpression:    aws.String("SET lastAccessedAt = :now"),
		ConditionExpression: aws.String("attribute_exists(#k)"),
		ExpressionAttributeNames: map[string]string{
			"#k": "key",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":now": &types.AttributeValueMemberS{Value: time.Now().UTC().Format(timeLayout)},
		},
	})
	if err == nil || isConditionalCheckFailure(err) {
		// A failed condition means the item no longer exists.
		return
	}
	slog.WarnContext(ctx, "credential: failed to update lastAccessedAt",
		"key", key, "reason", reason, "error", err)
}

// buildRawDecryptRequest checks the item's encryption attributes and builds the
// Cloud KMS request that decrypts its credential. It returns ErrDecryption if
// the item is malformed or its keyVersion isn't a version of an allowed key.
func (s *store) buildRawDecryptRequest(key string, item map[string]types.AttributeValue, credential string) (*kmspb.RawDecryptRequest, error) {
	formatVersion, _, err := numberAttribute(key, item, "encryptionFormatVersion")
	if err != nil {
		return nil, err
	}
	if formatVersion != supportedEncryptionFormatVersion {
		return nil, fmt.Errorf("%w: unsupported encryptionFormatVersion %q for key %s", ErrDecryption, formatVersion, key)
	}

	keyVersion, _, err := stringAttribute(key, item, "keyVersion")
	if err != nil {
		return nil, err
	}
	if keyVersion == "" {
		return nil, fmt.Errorf("%w: missing keyVersion for key %s", ErrDecryption, key)
	}
	m := cryptoKeyVersionNamePattern.FindStringSubmatch(keyVersion)
	if m == nil {
		return nil, fmt.Errorf("%w: keyVersion %s for key %s is not a version of an allowed KMS key", ErrDecryption, keyVersion, key)
	}
	if _, ok := s.allowedKMSKeyNames[m[1]]; !ok {
		return nil, fmt.Errorf("%w: keyVersion %s for key %s is not a version of an allowed KMS key", ErrDecryption, keyVersion, key)
	}

	// Go's base64 decoder silently skips line breaks; reject them so wrapped
	// base64 is invalid here, as it is for the Python package.
	if strings.ContainsAny(credential, "\r\n") {
		return nil, fmt.Errorf("%w: credential for key %s is not valid base64", ErrDecryption, key)
	}
	blob, err := base64.StdEncoding.DecodeString(credential)
	if err != nil {
		return nil, fmt.Errorf("%w: credential for key %s is not valid base64: %w", ErrDecryption, key, err)
	}
	if len(blob) < ivLength+tagLength {
		return nil, fmt.Errorf("%w: credential for key %s is too short to hold an IV and tag", ErrDecryption, key)
	}

	iv := blob[:ivLength]
	ciphertext := blob[ivLength:] // Cloud KMS expects the tag appended to the ciphertext
	aad := []byte(key)

	return &kmspb.RawDecryptRequest{
		Name:                              keyVersion,
		Ciphertext:                        ciphertext,
		CiphertextCrc32C:                  wrapperspb.Int64(crc32c(ciphertext)),
		InitializationVector:              iv,
		InitializationVectorCrc32C:        wrapperspb.Int64(crc32c(iv)),
		AdditionalAuthenticatedData:       aad,
		AdditionalAuthenticatedDataCrc32C: wrapperspb.Int64(crc32c(aad)),
		TagLength:                         tagLength,
	}, nil
}

// decrypt calls Cloud KMS RawDecrypt and verifies the integrity of the
// request and response, see
// https://cloud.google.com/kms/docs/data-integrity-guidelines.
func (s *store) decrypt(ctx context.Context, key string, req *kmspb.RawDecryptRequest) (string, error) {
	resp, err := s.kmsClient.RawDecrypt(ctx, req)
	if err != nil {
		return "", fmt.Errorf("decrypt credential %q: %w", key, err)
	}
	if !resp.GetVerifiedCiphertextCrc32C() ||
		!resp.GetVerifiedInitializationVectorCrc32C() ||
		!resp.GetVerifiedAdditionalAuthenticatedDataCrc32C() {
		return "", fmt.Errorf("%w: the decrypt request for key %s was corrupted in-transit", ErrDecryption, key)
	}
	plaintext := resp.GetPlaintext()
	if resp.GetPlaintextCrc32C() == nil || resp.GetPlaintextCrc32C().GetValue() != crc32c(plaintext) {
		return "", fmt.Errorf("%w: the decrypt response for key %s was corrupted in-transit", ErrDecryption, key)
	}
	if !utf8.Valid(plaintext) {
		return "", fmt.Errorf("%w: decrypted credential for key %s is not valid UTF-8", ErrDecryption, key)
	}
	return string(plaintext), nil
}

func keyAttr(key string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{
		"key": &types.AttributeValueMemberS{Value: key},
	}
}

func crc32c(data []byte) int64 {
	return int64(crc32.Checksum(data, castagnoli))
}

func isConditionalCheckFailure(err error) bool {
	var condErr *types.ConditionalCheckFailedException
	return errors.As(err, &condErr)
}

// stringAttribute returns the value of an item's S attribute. ok is false if
// the attribute is absent or NULL. It returns ErrDecryption if the attribute
// holds a different DynamoDB type.
func stringAttribute(key string, item map[string]types.AttributeValue, name string) (value string, ok bool, err error) {
	attr, present := item[name]
	if !present || isNull(attr) {
		return "", false, nil
	}
	v, isType := attr.(*types.AttributeValueMemberS)
	if !isType {
		return "", false, wrongTypeError(key, name, attr, "S")
	}
	return v.Value, true, nil
}

// numberAttribute returns the value of an item's N attribute, as DynamoDB's
// string representation. ok is false if the attribute is absent or NULL. It
// returns ErrDecryption if the attribute holds a different DynamoDB type.
func numberAttribute(key string, item map[string]types.AttributeValue, name string) (value string, ok bool, err error) {
	attr, present := item[name]
	if !present || isNull(attr) {
		return "", false, nil
	}
	v, isType := attr.(*types.AttributeValueMemberN)
	if !isType {
		return "", false, wrongTypeError(key, name, attr, "N")
	}
	return v.Value, true, nil
}

// boolAttribute returns the value of an item's BOOL attribute. ok is false if
// the attribute is absent or NULL. It returns ErrDecryption if the attribute
// holds a different DynamoDB type.
func boolAttribute(key string, item map[string]types.AttributeValue, name string) (value bool, ok bool, err error) {
	attr, present := item[name]
	if !present || isNull(attr) {
		return false, false, nil
	}
	v, isType := attr.(*types.AttributeValueMemberBOOL)
	if !isType {
		return false, false, wrongTypeError(key, name, attr, "BOOL")
	}
	return v.Value, true, nil
}

func isNull(attr types.AttributeValue) bool {
	_, null := attr.(*types.AttributeValueMemberNULL)
	return null
}

func wrongTypeError(key, name string, attr types.AttributeValue, want string) error {
	return fmt.Errorf("%w: attribute %s for key %s has DynamoDB type %s, expected %s",
		ErrDecryption, name, key, attributeTypeName(attr), want)
}

func attributeTypeName(attr types.AttributeValue) string {
	switch attr.(type) {
	case *types.AttributeValueMemberS:
		return "S"
	case *types.AttributeValueMemberN:
		return "N"
	case *types.AttributeValueMemberB:
		return "B"
	case *types.AttributeValueMemberBOOL:
		return "BOOL"
	case *types.AttributeValueMemberNULL:
		return "NULL"
	case *types.AttributeValueMemberSS:
		return "SS"
	case *types.AttributeValueMemberNS:
		return "NS"
	case *types.AttributeValueMemberBS:
		return "BS"
	case *types.AttributeValueMemberM:
		return "M"
	case *types.AttributeValueMemberL:
		return "L"
	default:
		return fmt.Sprintf("%T", attr)
	}
}
