package credential

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	testTable      = "credentials-test"
	testKey        = "0192a159-6cc4-4995-be3b-fe4c2230bc2a"
	testKMSKeyName = "projects/p/locations/global/keyRings/r/cryptoKeys/k"
	testKeyVersion = testKMSKeyName + "/cryptoKeyVersions/1"
	testPlaintext  = "s3cr3t-value"

	lastAccessedOnlyExpression = "SET lastAccessedAt = :now"
	itemExistsCondition        = "attribute_exists(#k)"
	usageExpression            = "SET lastAccessedAt = :now, lastUsedAt = :now ADD usageCounter :one"
	usageCondition             = "#en = :true"
)

var (
	testIV               = []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	testCiphertextAndTag = append([]byte("ciphertext-bytes"), bytes.Repeat([]byte("T"), 16)...)
	defaultCredential    = base64.StdEncoding.EncodeToString(append(slices.Clone(testIV), testCiphertextAndTag...))

	errConditionalCheckFailed = &types.ConditionalCheckFailedException{Message: new("The conditional request failed")}
	errThrottled              = &types.ProvisionedThroughputExceededException{Message: new("Throttled")}
	// DynamoDB also returns a ValidationException for data problems, e.g. an
	// item at the 400 KB size limit.
	errValidation = errors.New("ValidationException: Item size has exceeded the maximum allowed size")
)

// --- fakes -----------------------------------------------------------------

type response struct {
	out *dynamodb.UpdateItemOutput
	err error
}

// fakeDynamo returns a scripted GetItem result and scripted responses for
// successive UpdateItem calls. An UpdateItem call past the end of updates
// succeeds.
type fakeDynamo struct {
	item     map[string]types.AttributeValue
	getErr   error
	updates  []response
	gets     []*dynamodb.GetItemInput
	updateIn []*dynamodb.UpdateItemInput
}

func (f *fakeDynamo) GetItem(_ context.Context, in *dynamodb.GetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error) {
	f.gets = append(f.gets, in)
	if f.getErr != nil {
		return nil, f.getErr
	}
	return &dynamodb.GetItemOutput{Item: f.item}, nil
}

func (f *fakeDynamo) UpdateItem(_ context.Context, in *dynamodb.UpdateItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error) {
	f.updateIn = append(f.updateIn, in)
	if i := len(f.updateIn) - 1; i < len(f.updates) {
		return f.updates[i].out, f.updates[i].err
	}
	return &dynamodb.UpdateItemOutput{}, nil
}

type fakeKMS struct {
	resp     *kmspb.RawDecryptResponse
	err      error
	requests []*kmspb.RawDecryptRequest
}

func (f *fakeKMS) RawDecrypt(_ context.Context, req *kmspb.RawDecryptRequest, _ ...gax.CallOption) (*kmspb.RawDecryptResponse, error) {
	f.requests = append(f.requests, req)
	return f.resp, f.err
}

// --- builders ----------------------------------------------------------------

type itemOption func(map[string]types.AttributeValue)

func without(name string) itemOption {
	return func(item map[string]types.AttributeValue) { delete(item, name) }
}

func with(name string, attr types.AttributeValue) itemOption {
	return func(item map[string]types.AttributeValue) { item[name] = attr }
}

func disabled() itemOption {
	return with("enabled", &types.AttributeValueMemberBOOL{Value: false})
}

func withCredential(credential string) itemOption {
	return with("credential", &types.AttributeValueMemberS{Value: credential})
}

func withKeyVersion(keyVersion string) itemOption {
	return with("keyVersion", &types.AttributeValueMemberS{Value: keyVersion})
}

func withFormatVersion(version string) itemOption {
	return with("encryptionFormatVersion", &types.AttributeValueMemberN{Value: version})
}

// testItem builds an enabled, well-formed item, then applies opts.
func testItem(opts ...itemOption) map[string]types.AttributeValue {
	item := map[string]types.AttributeValue{
		"key":                     &types.AttributeValueMemberS{Value: testKey},
		"enabled":                 &types.AttributeValueMemberBOOL{Value: true},
		"credential":              &types.AttributeValueMemberS{Value: defaultCredential},
		"encryptionFormatVersion": &types.AttributeValueMemberN{Value: "1"},
		"keyVersion":              &types.AttributeValueMemberS{Value: testKeyVersion},
	}
	for _, opt := range opts {
		opt(item)
	}
	return item
}

func decryptResponse(plaintext []byte) *kmspb.RawDecryptResponse {
	return &kmspb.RawDecryptResponse{
		Plaintext:                                 plaintext,
		PlaintextCrc32C:                           wrapperspb.Int64(crc32c(plaintext)),
		VerifiedCiphertextCrc32C:                  true,
		VerifiedInitializationVectorCrc32C:        true,
		VerifiedAdditionalAuthenticatedDataCrc32C: true,
	}
}

// newTestStore returns a store over fakes. Every UpdateItem request the test
// sends is checked for matching placeholders when the test ends.
func newTestStore(t *testing.T, item map[string]types.AttributeValue, allowed ...string) (*store, *fakeDynamo, *fakeKMS) {
	t.Helper()
	if len(allowed) == 0 {
		allowed = []string{testKMSKeyName}
	}
	names, err := parseAllowedKMSKeyNames(strings.Join(allowed, ","))
	if err != nil {
		t.Fatalf("parseAllowedKMSKeyNames: %v", err)
	}
	dyn := &fakeDynamo{item: item}
	k := &fakeKMS{resp: decryptResponse([]byte(testPlaintext))}
	t.Cleanup(func() {
		for _, in := range dyn.updateIn {
			assertPlaceholdersMatch(t, in)
		}
	})
	return &store{client: dyn, kmsClient: k, tableName: testTable, allowedKMSKeyNames: names}, dyn, k
}

// captureLogs routes slog's default logger into a buffer for the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// --- assertions --------------------------------------------------------------

var (
	valuePlaceholder = regexp.MustCompile(`:[A-Za-z0-9_]+`)
	namePlaceholder  = regexp.MustCompile(`#[A-Za-z0-9_]+`)
)

// assertPlaceholdersMatch checks that a request defines exactly the
// placeholders its expressions use. DynamoDB rejects any mismatch with a
// ValidationException, which get only logs, and the fakes would never see it.
func assertPlaceholdersMatch(t *testing.T, in *dynamodb.UpdateItemInput) {
	t.Helper()
	exprs := deref(in.UpdateExpression) + " " + deref(in.ConditionExpression)
	check := func(re *regexp.Regexp, defined []string, what string) {
		used := re.FindAllString(exprs, -1)
		slices.Sort(used)
		used = slices.Compact(used)
		slices.Sort(defined)
		if !slices.Equal(used, defined) {
			t.Errorf("%s: expressions use %v, request defines %v", what, used, defined)
		}
	}
	var values, names []string
	for k := range in.ExpressionAttributeValues {
		values = append(values, k)
	}
	for k := range in.ExpressionAttributeNames {
		names = append(names, k)
	}
	check(valuePlaceholder, values, "ExpressionAttributeValues")
	check(namePlaceholder, names, "ExpressionAttributeNames")
	// DynamoDB also rejects a map that is passed but empty.
	if in.ExpressionAttributeValues != nil && len(in.ExpressionAttributeValues) == 0 {
		t.Error("ExpressionAttributeValues must not be passed empty")
	}
	if in.ExpressionAttributeNames != nil && len(in.ExpressionAttributeNames) == 0 {
		t.Error("ExpressionAttributeNames must not be passed empty")
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func assertLastAccessedUpdate(t *testing.T, in *dynamodb.UpdateItemInput) {
	t.Helper()
	if got := deref(in.UpdateExpression); got != lastAccessedOnlyExpression {
		t.Errorf("UpdateExpression = %q, want %q", got, lastAccessedOnlyExpression)
	}
	// Conditioned on the item existing, so an item deleted since the read
	// isn't recreated.
	if got := deref(in.ConditionExpression); got != itemExistsCondition {
		t.Errorf("ConditionExpression = %q, want %q", got, itemExistsCondition)
	}
	if got := in.ExpressionAttributeNames["#k"]; got != "key" {
		t.Errorf(`ExpressionAttributeNames["#k"] = %q, want "key"`, got)
	}
}

func assertLastAccessedOnlyUpdate(t *testing.T, dyn *fakeDynamo) {
	t.Helper()
	if len(dyn.updateIn) != 1 {
		t.Fatalf("expected 1 UpdateItem call, got %d", len(dyn.updateIn))
	}
	assertLastAccessedUpdate(t, dyn.updateIn[0])
}

func assertUsageUpdate(t *testing.T, in *dynamodb.UpdateItemInput) {
	t.Helper()
	if got := deref(in.UpdateExpression); got != usageExpression {
		t.Errorf("UpdateExpression = %q, want %q", got, usageExpression)
	}
	if got := deref(in.ConditionExpression); got != usageCondition {
		t.Errorf("ConditionExpression = %q, want %q", got, usageCondition)
	}
}

// --- configuration -----------------------------------------------------------

var envVars = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION", "TABLE_NAME",
	"GCP_SERVICE_ACCOUNT_KEY", "ALLOWED_KMS_KEY_NAMES",
}

// setValidEnv sets every environment variable newStore reads to a valid value.
func setValidEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "test-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "ap-southeast-2")
	t.Setenv("TABLE_NAME", testTable)
	t.Setenv("GCP_SERVICE_ACCOUNT_KEY", testServiceAccountKey(t))
	t.Setenv("ALLOWED_KMS_KEY_NAMES", testKMSKeyName)
	// Optional: unset (empty) turns the decrypt cache off.
	t.Setenv("DECRYPT_CACHE_TTL_SECONDS", "")
}

// testServiceAccountKey returns a syntactically valid service account key
// JSON. Building a KMS client from it makes no network call.
func testServiceAccountKey(t *testing.T) string {
	t.Helper()
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(pk)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	b, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "p",
		"private_key_id": "test",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   "test@p.iam.gserviceaccount.com",
		"client_id":      "1",
		"token_uri":      "https://oauth2.googleapis.com/token",
	})
	if err != nil {
		t.Fatalf("marshal service account key: %v", err)
	}
	return string(b)
}

func TestNewStoreSucceedsWithValidEnv(t *testing.T) {
	setValidEnv(t)
	t.Setenv("ALLOWED_KMS_KEY_NAMES", " "+testKMSKeyName+" , projects/p/locations/global/keyRings/r/cryptoKeys/other")

	s, err := newStore(context.Background())
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}
	if s.tableName != testTable {
		t.Errorf("tableName = %q, want %q", s.tableName, testTable)
	}
	if len(s.allowedKMSKeyNames) != 2 {
		t.Errorf("allowedKMSKeyNames = %v, want 2 entries", s.allowedKMSKeyNames)
	}
}

func TestNewStoreRequiresEveryEnvVar(t *testing.T) {
	for _, name := range envVars {
		t.Run(name, func(t *testing.T) {
			setValidEnv(t)
			t.Setenv(name, "")
			_, err := newStore(context.Background())
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("err = %v, want one naming %s", err, name)
			}
		})
	}
}

func TestNewStoreRejectsServiceAccountKeyFilePath(t *testing.T) {
	setValidEnv(t)
	t.Setenv("GCP_SERVICE_ACCOUNT_KEY", "/path/to/service-account-key.json")
	_, err := newStore(context.Background())
	if err == nil || !strings.Contains(err.Error(), "GCP_SERVICE_ACCOUNT_KEY") {
		t.Fatalf("err = %v, want one naming GCP_SERVICE_ACCOUNT_KEY", err)
	}
}

func TestParseAllowedKMSKeyNamesRejectsInvalid(t *testing.T) {
	for name, value := range map[string]string{
		"blank":            " ",
		"key-version-name": testKeyVersion,
		"key-ring-name":    "projects/p/locations/global/keyRings/r",
		"trailing-slash":   testKMSKeyName + "/",
		"empty-entry":      testKMSKeyName + ",",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAllowedKMSKeyNames(value); err == nil || !strings.Contains(err.Error(), "ALLOWED_KMS_KEY_NAMES") {
				t.Fatalf("err = %v, want one naming ALLOWED_KMS_KEY_NAMES", err)
			}
		})
	}
}

func TestGetDefaultStoreCachesFailureUntilBackoffElapses(t *testing.T) {
	setValidEnv(t)
	t.Setenv("TABLE_NAME", "")

	oldBackoff := storeRetryBackoff
	t.Cleanup(func() {
		storeMu.Lock()
		defaultStore, storeErr, storeErrAt, storeRetryBackoff = nil, nil, time.Time{}, oldBackoff
		storeMu.Unlock()
	})
	storeMu.Lock()
	defaultStore, storeErr, storeErrAt, storeRetryBackoff = nil, nil, time.Time{}, 20*time.Millisecond
	storeMu.Unlock()

	ctx := context.Background()

	if _, err := getDefaultStore(ctx); err == nil {
		t.Fatalf("expected error with TABLE_NAME unset, got nil")
	}

	// TABLE_NAME is now valid, but a call inside the backoff window must
	// still return the cached failure instead of retrying immediately.
	t.Setenv("TABLE_NAME", testTable)
	if _, err := getDefaultStore(ctx); err == nil {
		t.Fatalf("expected cached error within backoff window, got nil")
	}

	// Once the backoff has elapsed, the next call must retry and succeed.
	time.Sleep(30 * time.Millisecond)
	s, err := getDefaultStore(ctx)
	if err != nil {
		t.Fatalf("getDefaultStore after backoff: %v", err)
	}
	if s == nil {
		t.Fatal("expected a non-nil store after backoff elapses")
	}
}

// --- get ---------------------------------------------------------------------

func TestGetMissingItemReturnsNotFoundWithoutUpdate(t *testing.T) {
	s, dyn, k := newTestStore(t, nil)

	if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if len(dyn.updateIn) != 0 || len(k.requests) != 0 {
		t.Errorf("expected no UpdateItem or RawDecrypt, got %d and %d", len(dyn.updateIn), len(k.requests))
	}
}

func TestGetItemErrorPropagates(t *testing.T) {
	boom := errors.New("throttled")
	s, dyn, _ := newTestStore(t, nil)
	dyn.getErr = boom

	_, err := s.get(context.Background(), testKey)
	if !errors.Is(err, boom) || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want wrapped %v and not ErrNotFound", err, boom)
	}
	if len(dyn.updateIn) != 0 {
		t.Errorf("expected no UpdateItem, got %d", len(dyn.updateIn))
	}
}

var unusableItems = map[string]map[string]types.AttributeValue{
	"disabled":                   testItem(disabled()),
	"enabled-without-credential": testItem(without("credential")),
}

func TestGetUnusableItemUpdatesLastAccessedOnly(t *testing.T) {
	for name, item := range unusableItems {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, item)

			if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
				t.Fatalf("err = %v, want ErrNotFound", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertLastAccessedOnlyUpdate(t, dyn)
		})
	}
}

func TestGetEnabledItemIsDecryptedAndUsageCounted(t *testing.T) {
	s, dyn, k := newTestStore(t, testItem())

	got, err := s.get(context.Background(), testKey)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if want := (Result{Plaintext: testPlaintext}); got != want {
		t.Errorf("result = %+v, want %+v", got, want)
	}

	if len(dyn.gets) != 1 {
		t.Fatalf("expected 1 GetItem call, got %d", len(dyn.gets))
	}
	if in := dyn.gets[0]; deref(in.TableName) != testTable || in.ConsistentRead == nil || !*in.ConsistentRead {
		t.Errorf("GetItem must be a consistent read of %s, got table %q ConsistentRead %v", testTable, deref(in.TableName), in.ConsistentRead)
	}

	if len(k.requests) != 1 {
		t.Fatalf("expected 1 RawDecrypt call, got %d", len(k.requests))
	}
	req := k.requests[0]
	aad := []byte(testKey)
	switch {
	case req.GetName() != testKeyVersion:
		t.Errorf("Name = %q, want %q", req.GetName(), testKeyVersion)
	case !bytes.Equal(req.GetCiphertext(), testCiphertextAndTag):
		t.Errorf("Ciphertext = %q, want %q", req.GetCiphertext(), testCiphertextAndTag)
	case req.GetCiphertextCrc32C().GetValue() != crc32c(testCiphertextAndTag):
		t.Error("CiphertextCrc32C mismatch")
	case !bytes.Equal(req.GetInitializationVector(), testIV):
		t.Errorf("InitializationVector = %v, want %v", req.GetInitializationVector(), testIV)
	case req.GetInitializationVectorCrc32C().GetValue() != crc32c(testIV):
		t.Error("InitializationVectorCrc32C mismatch")
	case !bytes.Equal(req.GetAdditionalAuthenticatedData(), aad):
		t.Errorf("AdditionalAuthenticatedData = %q, want %q", req.GetAdditionalAuthenticatedData(), aad)
	case req.GetAdditionalAuthenticatedDataCrc32C().GetValue() != crc32c(aad):
		t.Error("AdditionalAuthenticatedDataCrc32C mismatch")
	case req.GetTagLength() != 16:
		t.Errorf("TagLength = %d, want 16", req.GetTagLength())
	}

	if len(dyn.updateIn) != 1 {
		t.Fatalf("expected 1 UpdateItem call, got %d", len(dyn.updateIn))
	}
	in := dyn.updateIn[0]
	assertUsageUpdate(t, in)
	if v, ok := in.ExpressionAttributeValues[":true"].(*types.AttributeValueMemberBOOL); !ok || !v.Value {
		t.Errorf(":true = %#v, want BOOL true", in.ExpressionAttributeValues[":true"])
	}
	if v, ok := in.ExpressionAttributeValues[":one"].(*types.AttributeValueMemberN); !ok || v.Value != "1" {
		t.Errorf(":one = %#v, want N 1", in.ExpressionAttributeValues[":one"])
	}
}

func TestGetInvalidItemReturnsDecryptionErrorWithoutKMSCallOrUsageCount(t *testing.T) {
	for name, item := range map[string]map[string]types.AttributeValue{
		"missing-format-version":     testItem(without("encryptionFormatVersion")),
		"unsupported-format-version": testItem(withFormatVersion("2")),
		"missing-key-version":        testItem(without("keyVersion")),
		"empty-key-version":          testItem(withKeyVersion("")),
		"invalid-base64":             testItem(withCredential("not base64!")),
		"wrapped-base64":             testItem(withCredential(defaultCredential[:20] + "\n" + defaultCredential[20:])),
		"too-short":                  testItem(withCredential(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 27)))),
		"empty-credential":           testItem(withCredential("")),
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, item)

			if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrDecryption) {
				t.Fatalf("err = %v, want ErrDecryption", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertLastAccessedOnlyUpdate(t, dyn)
		})
	}
}

func TestGetBadDecryptResponseReturnsDecryptionErrorWithoutUsageCount(t *testing.T) {
	notVerified := decryptResponse([]byte(testPlaintext))
	notVerified.VerifiedAdditionalAuthenticatedDataCrc32C = false
	crcMismatch := decryptResponse([]byte(testPlaintext))
	crcMismatch.PlaintextCrc32C = wrapperspb.Int64(12345)
	crcMissing := decryptResponse([]byte(testPlaintext))
	crcMissing.PlaintextCrc32C = nil

	for name, resp := range map[string]*kmspb.RawDecryptResponse{
		"request-not-verified":   notVerified,
		"plaintext-crc-mismatch": crcMismatch,
		"plaintext-crc-missing":  crcMissing,
		"plaintext-not-utf8":     decryptResponse([]byte("\xff\xfe not utf-8")),
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, testItem())
			k.resp = resp

			if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrDecryption) {
				t.Fatalf("err = %v, want ErrDecryption", err)
			}
			assertLastAccessedOnlyUpdate(t, dyn)
		})
	}
}

func TestGetKMSErrorPropagatesWithoutUsageCount(t *testing.T) {
	s, dyn, k := newTestStore(t, testItem())
	k.resp, k.err = nil, status.Error(codes.InvalidArgument, "Decryption failed")

	_, err := s.get(context.Background(), testKey)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("err = %v, want the KMS InvalidArgument error", err)
	}
	if errors.Is(err, ErrDecryption) || errors.Is(err, ErrNotFound) {
		t.Errorf("a KMS error must be returned as it is, got %v", err)
	}
	assertLastAccessedOnlyUpdate(t, dyn)
}

func TestGetFailedLastAccessedUpdateDoesNotHideDecryptionError(t *testing.T) {
	logs := captureLogs(t)
	s, dyn, k := newTestStore(t, testItem())
	k.resp, k.err = nil, status.Error(codes.PermissionDenied, "Permission denied")
	dyn.updates = []response{{err: errThrottled}}

	if _, err := s.get(context.Background(), testKey); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v, want the KMS PermissionDenied error", err)
	}
	assertLastAccessedOnlyUpdate(t, dyn)
	if out := logs.String(); !strings.Contains(out, "failed to update lastAccessedAt") ||
		!strings.Contains(out, `reason="after a decryption failure"`) {
		t.Errorf("expected a lastAccessedAt warning after a decryption failure, got logs:\n%s", out)
	}
}

func TestGetItemDeletedBeforeDecryptionFailureIsNotRecreated(t *testing.T) {
	logs := captureLogs(t)
	s, dyn, k := newTestStore(t, testItem())
	k.resp, k.err = nil, status.Error(codes.InvalidArgument, "Decryption failed")
	dyn.updates = []response{{err: errConditionalCheckFailed}}

	if _, err := s.get(context.Background(), testKey); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("err = %v, want the KMS InvalidArgument error", err)
	}
	assertLastAccessedOnlyUpdate(t, dyn)
	if out := logs.String(); out != "" {
		t.Errorf("expected no logs, got:\n%s", out)
	}
}

func TestGetFailedUsageUpdateStillReturnsCredential(t *testing.T) {
	for name, updateErr := range map[string]error{
		"throttled":            errThrottled,
		"validation-exception": errValidation,
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			s, dyn, _ := newTestStore(t, testItem())
			dyn.updates = []response{{err: updateErr}}

			got, err := s.get(context.Background(), testKey)
			if want := (Result{Plaintext: testPlaintext}); err != nil || got != want {
				t.Fatalf("get = %+v, %v; want %+v, nil", got, err, want)
			}
			// Only the usage update ran: a failed usage update doesn't fall
			// through to a lastAccessedAt update.
			if len(dyn.updateIn) != 1 {
				t.Fatalf("expected 1 UpdateItem call, got %d", len(dyn.updateIn))
			}
			assertUsageUpdate(t, dyn.updateIn[0])
			if !strings.Contains(logs.String(), "failed to update usage") {
				t.Errorf("expected a usage warning, got logs:\n%s", logs.String())
			}
		})
	}
}

func TestGetItemDisabledAfterReadReturnsNotFoundWithoutUsageCount(t *testing.T) {
	logs := captureLogs(t)
	s, dyn, _ := newTestStore(t, testItem())
	dyn.updates = []response{{err: errConditionalCheckFailed}, {out: &dynamodb.UpdateItemOutput{}}}

	if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if len(dyn.updateIn) != 2 {
		t.Fatalf("expected 2 UpdateItem calls, got %d", len(dyn.updateIn))
	}
	assertUsageUpdate(t, dyn.updateIn[0])
	assertLastAccessedUpdate(t, dyn.updateIn[1])
	// A disabled item is expected, not a failure.
	if out := logs.String(); out != "" {
		t.Errorf("expected no logs, got:\n%s", out)
	}
}

func TestGetItemDeletedAfterReadReturnsNotFoundWithoutRecreatingIt(t *testing.T) {
	logs := captureLogs(t)
	s, dyn, _ := newTestStore(t, testItem())
	// Both updates fail their conditions, as they would for a deleted item.
	dyn.updates = []response{{err: errConditionalCheckFailed}, {err: errConditionalCheckFailed}}

	if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if len(dyn.updateIn) != 2 {
		t.Fatalf("expected 2 UpdateItem calls, got %d", len(dyn.updateIn))
	}
	assertUsageUpdate(t, dyn.updateIn[0])
	assertLastAccessedUpdate(t, dyn.updateIn[1])
	if out := logs.String(); out != "" {
		t.Errorf("expected no logs, got:\n%s", out)
	}
}

func TestGetItemDisabledAfterReadWithFailedLastAccessedUpdateReturnsNotFound(t *testing.T) {
	logs := captureLogs(t)
	s, dyn, _ := newTestStore(t, testItem())
	dyn.updates = []response{{err: errConditionalCheckFailed}, {err: errThrottled}}

	if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if len(dyn.updateIn) != 2 {
		t.Fatalf("expected 2 UpdateItem calls, got %d", len(dyn.updateIn))
	}
	if out := logs.String(); !strings.Contains(out, "failed to update lastAccessedAt") ||
		!strings.Contains(out, `reason="for an item disabled or deleted during the call"`) {
		t.Errorf("expected a lastAccessedAt warning for an item disabled during the call, got logs:\n%s", out)
	}
}

func TestGetUnusableItemDeletedAfterReadReturnsNotFoundWithoutLogging(t *testing.T) {
	for name, item := range unusableItems {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			s, dyn, _ := newTestStore(t, item)
			dyn.updates = []response{{err: errConditionalCheckFailed}}

			if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
				t.Fatalf("err = %v, want ErrNotFound", err)
			}
			assertLastAccessedOnlyUpdate(t, dyn)
			if out := logs.String(); out != "" {
				t.Errorf("expected no logs, got:\n%s", out)
			}
		})
	}
}

func TestGetFailedLastAccessedUpdateOnUnusableItemStillReturnsNotFound(t *testing.T) {
	for name, item := range unusableItems {
		for errName, updateErr := range map[string]error{"throttled": errThrottled, "validation-exception": errValidation} {
			t.Run(name+"/"+errName, func(t *testing.T) {
				logs := captureLogs(t)
				s, dyn, _ := newTestStore(t, item)
				dyn.updates = []response{{err: updateErr}}

				if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
					t.Fatalf("err = %v, want ErrNotFound", err)
				}
				assertLastAccessedOnlyUpdate(t, dyn)
				if out := logs.String(); !strings.Contains(out, "failed to update lastAccessedAt") ||
					!strings.Contains(out, "key="+testKey) ||
					!strings.Contains(out, `reason="for a disabled item or one without a credential"`) {
					t.Errorf("expected a lastAccessedAt warning for a disabled item, got logs:\n%s", out)
				}
			})
		}
	}
}

func TestGetAllowedKMSKeyVersionIsDecrypted(t *testing.T) {
	keyVersion := testKMSKeyName + "/cryptoKeyVersions/7"
	s, _, k := newTestStore(t, testItem(withKeyVersion(keyVersion)),
		"projects/p/locations/global/keyRings/r/cryptoKeys/other", testKMSKeyName)

	got, err := s.get(context.Background(), testKey)
	if want := (Result{Plaintext: testPlaintext}); err != nil || got != want {
		t.Fatalf("get = %+v, %v; want %+v, nil", got, err, want)
	}
	if name := k.requests[0].GetName(); name != keyVersion {
		t.Errorf("RawDecrypt Name = %q, want %q", name, keyVersion)
	}
}

func TestGetKeyVersionOutsideAllowedKeysReturnsDecryptionErrorWithoutKMSCall(t *testing.T) {
	for name, keyVersion := range map[string]string{
		"another-project":          "projects/attacker/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		"key-sharing-the-prefix":   testKMSKeyName + "2/cryptoKeyVersions/1",
		"key-name-without-version": testKMSKeyName,
		"nested-under-allowed-key": testKMSKeyName + "/cryptoKeyVersions/1/cryptoKeyVersions/2",
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, testItem(withKeyVersion(keyVersion)))

			_, err := s.get(context.Background(), testKey)
			if !errors.Is(err, ErrDecryption) || !strings.Contains(err.Error(), "is not a version of an allowed KMS key") {
				t.Fatalf("err = %v, want ErrDecryption for a disallowed key", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertLastAccessedOnlyUpdate(t, dyn)
		})
	}
}

// malformedItems are malformed in a way get detects before calling KMS.
var malformedItems = map[string]map[string]types.AttributeValue{
	"enabled-as-string":          testItem(with("enabled", &types.AttributeValueMemberS{Value: "true"})),
	"credential-as-binary":       testItem(with("credential", &types.AttributeValueMemberB{Value: []byte("raw bytes")})),
	"key-version-as-string-set":  testItem(with("keyVersion", &types.AttributeValueMemberSS{Value: []string{testKeyVersion}})),
	"unsupported-format-version": testItem(withFormatVersion("2")),
	"invalid-base64":             testItem(withCredential("not base64!")),
	"disallowed-key-version":     testItem(withKeyVersion("projects/attacker/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1")),
}

func TestGetMalformedItemDeletedAfterReadIsNotRecreatedOrLogged(t *testing.T) {
	for name, item := range malformedItems {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			s, dyn, k := newTestStore(t, item)
			dyn.updates = []response{{err: errConditionalCheckFailed}}

			if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrDecryption) {
				t.Fatalf("err = %v, want ErrDecryption", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertLastAccessedOnlyUpdate(t, dyn)
			if out := logs.String(); out != "" {
				t.Errorf("expected no logs, got:\n%s", out)
			}
		})
	}
}

func TestGetFailedLastAccessedUpdateForMalformedItemIsLoggedAsMalformed(t *testing.T) {
	for name, item := range malformedItems {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			s, dyn, k := newTestStore(t, item)
			dyn.updates = []response{{err: errThrottled}}

			if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrDecryption) {
				t.Fatalf("err = %v, want ErrDecryption", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertLastAccessedOnlyUpdate(t, dyn)
			out := logs.String()
			if !strings.Contains(out, "failed to update lastAccessedAt") || !strings.Contains(out, `reason="for a malformed item"`) {
				t.Errorf("expected a lastAccessedAt warning for a malformed item, got logs:\n%s", out)
			}
			if strings.Contains(out, "after a decryption failure") {
				t.Errorf("a malformed item must not be logged as a decryption failure, got logs:\n%s", out)
			}
		})
	}
}

func TestGetAttributeWithWrongTypeReturnsDecryptionError(t *testing.T) {
	for name, tc := range map[string]struct {
		item      map[string]types.AttributeValue
		attribute string
	}{
		"enabled-as-string":         {testItem(with("enabled", &types.AttributeValueMemberS{Value: "true"})), "enabled"},
		"credential-as-binary":      {testItem(with("credential", &types.AttributeValueMemberB{Value: []byte("raw bytes")})), "credential"},
		"format-version-as-string":  {testItem(with("encryptionFormatVersion", &types.AttributeValueMemberS{Value: "1"})), "encryptionFormatVersion"},
		"key-version-as-string-set": {testItem(with("keyVersion", &types.AttributeValueMemberSS{Value: []string{testKeyVersion}})), "keyVersion"},
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, tc.item)

			_, err := s.get(context.Background(), testKey)
			want := "attribute " + tc.attribute + " for key " + testKey + " has DynamoDB type"
			if !errors.Is(err, ErrDecryption) || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want ErrDecryption containing %q", err, want)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertLastAccessedOnlyUpdate(t, dyn)
		})
	}
}

func TestGetNullOrUnreadAttributeCountsAsAbsent(t *testing.T) {
	for name, item := range map[string]map[string]types.AttributeValue{
		"enabled-null":    testItem(with("enabled", &types.AttributeValueMemberNULL{Value: true})),
		"credential-null": testItem(with("credential", &types.AttributeValueMemberNULL{Value: true})),
		// A disabled item's credential isn't read, so its type doesn't matter.
		"disabled-with-binary-credential": testItem(disabled(), with("credential", &types.AttributeValueMemberB{Value: []byte("raw bytes")})),
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, item)

			if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrNotFound) {
				t.Fatalf("err = %v, want ErrNotFound", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertLastAccessedOnlyUpdate(t, dyn)
		})
	}
}

// --- decryptItem -------------------------------------------------------------

// assertTableUntouched checks that decryptItem neither read nor wrote the table.
func assertTableUntouched(t *testing.T, dyn *fakeDynamo) {
	t.Helper()
	if len(dyn.gets) != 0 || len(dyn.updateIn) != 0 {
		t.Errorf("expected no GetItem or UpdateItem, got %d and %d", len(dyn.gets), len(dyn.updateIn))
	}
}

func TestDecryptItemDecryptsWithoutTouchingTable(t *testing.T) {
	s, dyn, k := newTestStore(t, nil)

	got, err := s.decryptItem(context.Background(), testKey, testItem())
	if err != nil || got != testPlaintext {
		t.Fatalf("decryptItem = %q, %v; want %q, nil", got, err, testPlaintext)
	}
	if len(k.requests) != 1 {
		t.Fatalf("expected 1 RawDecrypt call, got %d", len(k.requests))
	}
	req := k.requests[0]
	if req.GetName() != testKeyVersion || !bytes.Equal(req.GetAdditionalAuthenticatedData(), []byte(testKey)) ||
		!bytes.Equal(req.GetInitializationVector(), testIV) || !bytes.Equal(req.GetCiphertext(), testCiphertextAndTag) {
		t.Errorf("unexpected RawDecrypt request: %v", req)
	}
	assertTableUntouched(t, dyn)
}

func TestDecryptItemUnusableItemReturnsNotFoundWithoutKMSCall(t *testing.T) {
	cases := map[string]map[string]types.AttributeValue{
		"enabled-null":                    testItem(with("enabled", &types.AttributeValueMemberNULL{Value: true})),
		"credential-null":                 testItem(with("credential", &types.AttributeValueMemberNULL{Value: true})),
		"disabled-with-binary-credential": testItem(disabled(), with("credential", &types.AttributeValueMemberB{Value: []byte("raw bytes")})),
	}
	for name, item := range unusableItems {
		cases[name] = item
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, nil)

			if _, err := s.decryptItem(context.Background(), testKey, item); !errors.Is(err, ErrNotFound) {
				t.Fatalf("err = %v, want ErrNotFound", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertTableUntouched(t, dyn)
		})
	}
}

func TestDecryptItemMalformedItemReturnsDecryptionErrorWithoutKMSCall(t *testing.T) {
	cases := map[string]map[string]types.AttributeValue{
		"missing-key":            testItem(without("key")),
		"different-key":          testItem(with("key", &types.AttributeValueMemberS{Value: "another-key"})),
		"key-as-number":          testItem(with("key", &types.AttributeValueMemberN{Value: "1"})),
		"missing-format-version": testItem(without("encryptionFormatVersion")),
		"missing-key-version":    testItem(without("keyVersion")),
		"too-short":              testItem(withCredential(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 27)))),
		"empty-credential":       testItem(withCredential("")),
		"format-version-as-string": testItem(with("encryptionFormatVersion",
			&types.AttributeValueMemberS{Value: "1"})),
	}
	for name, item := range malformedItems {
		cases[name] = item
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, nil)

			if _, err := s.decryptItem(context.Background(), testKey, item); !errors.Is(err, ErrDecryption) {
				t.Fatalf("err = %v, want ErrDecryption", err)
			}
			if len(k.requests) != 0 {
				t.Errorf("expected no RawDecrypt, got %d", len(k.requests))
			}
			assertTableUntouched(t, dyn)
		})
	}
}

func TestDecryptItemBadDecryptResponseReturnsDecryptionError(t *testing.T) {
	notVerified := decryptResponse([]byte(testPlaintext))
	notVerified.VerifiedCiphertextCrc32C = false
	crcMismatch := decryptResponse([]byte(testPlaintext))
	crcMismatch.PlaintextCrc32C = wrapperspb.Int64(12345)

	for name, resp := range map[string]*kmspb.RawDecryptResponse{
		"request-not-verified":   notVerified,
		"plaintext-crc-mismatch": crcMismatch,
		"plaintext-not-utf8":     decryptResponse([]byte("\xff\xfe not utf-8")),
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k := newTestStore(t, nil)
			k.resp = resp

			if _, err := s.decryptItem(context.Background(), testKey, testItem()); !errors.Is(err, ErrDecryption) {
				t.Fatalf("err = %v, want ErrDecryption", err)
			}
			assertTableUntouched(t, dyn)
		})
	}
}

func TestDecryptItemKMSErrorPropagates(t *testing.T) {
	s, dyn, k := newTestStore(t, nil)
	k.resp, k.err = nil, status.Error(codes.InvalidArgument, "Decryption failed")

	_, err := s.decryptItem(context.Background(), testKey, testItem())
	if status.Code(err) != codes.InvalidArgument || errors.Is(err, ErrDecryption) || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want the KMS InvalidArgument error as it is", err)
	}
	assertTableUntouched(t, dyn)
}

func TestDecryptItemRequiresConfiguration(t *testing.T) {
	setValidEnv(t)
	t.Setenv("ALLOWED_KMS_KEY_NAMES", "")
	t.Cleanup(func() {
		storeMu.Lock()
		defaultStore, storeErr, storeErrAt = nil, nil, time.Time{}
		storeMu.Unlock()
	})
	storeMu.Lock()
	defaultStore, storeErr, storeErrAt = nil, nil, time.Time{}
	storeMu.Unlock()

	_, err := DecryptItem(context.Background(), testKey, testItem())
	if err == nil || !strings.Contains(err.Error(), "ALLOWED_KMS_KEY_NAMES") {
		t.Fatalf("err = %v, want one naming ALLOWED_KMS_KEY_NAMES", err)
	}
}

// --- decrypt cache -----------------------------------------------------------

const testCacheTTL = 300 * time.Second

// fakeClocks replaces readClocks for the test. Both clocks start at an
// arbitrary point and move only when the test moves them.
type fakeClocks struct {
	now clockReading
}

func useFakeClocks(t *testing.T) *fakeClocks {
	t.Helper()
	c := &fakeClocks{now: clockReading{
		mono: time.Hour,
		wall: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC),
	}}
	old := readClocks
	readClocks = func() clockReading { return c.now }
	t.Cleanup(func() { readClocks = old })
	return c
}

// advance moves both clocks by d, as ordinary elapsed time does.
func (c *fakeClocks) advance(d time.Duration) {
	c.now.mono += d
	c.now.wall = c.now.wall.Add(d)
}

// newCachingTestStore returns a store over fakes with the decrypt cache on,
// and fake clocks.
func newCachingTestStore(t *testing.T, item map[string]types.AttributeValue) (*store, *fakeDynamo, *fakeKMS, *fakeClocks) {
	t.Helper()
	clocks := useFakeClocks(t)
	s, dyn, k := newTestStore(t, item)
	s.decryptCacheTTL = testCacheTTL
	return s, dyn, k, clocks
}

// mustGet calls s.get and checks it returns want.
func mustGet(t *testing.T, s *store, want Result) {
	t.Helper()
	got, err := s.get(context.Background(), testKey)
	if err != nil || got != want {
		t.Fatalf("get = %+v, %v; want %+v, nil", got, err, want)
	}
}

var (
	fromKMS   = Result{Plaintext: testPlaintext, FromCache: false}
	fromCache = Result{Plaintext: testPlaintext, FromCache: true}
)

func assertKMSCalls(t *testing.T, k *fakeKMS, want int) {
	t.Helper()
	if len(k.requests) != want {
		t.Fatalf("expected %d RawDecrypt calls, got %d", want, len(k.requests))
	}
}

func TestGetCacheIsOffByDefault(t *testing.T) {
	useFakeClocks(t)
	s, _, k := newTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	mustGet(t, s, fromKMS)
	assertKMSCalls(t, k, 2)
	if len(s.decryptCache) != 0 {
		t.Errorf("expected an empty cache with the cache off, got %d entries", len(s.decryptCache))
	}
}

func TestGetCacheHitSkipsKMSButStillReadsItemAndCountsUsage(t *testing.T) {
	s, dyn, k, clocks := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	clocks.advance(testCacheTTL - time.Second)
	mustGet(t, s, fromCache)

	assertKMSCalls(t, k, 1)
	if len(dyn.gets) != 2 {
		t.Fatalf("expected 2 GetItem calls, got %d", len(dyn.gets))
	}
	for _, in := range dyn.gets {
		if in.ConsistentRead == nil || !*in.ConsistentRead {
			t.Errorf("GetItem must be a consistent read even on a cache hit")
		}
	}
	if len(dyn.updateIn) != 2 {
		t.Fatalf("expected 2 UpdateItem calls, got %d", len(dyn.updateIn))
	}
	for _, in := range dyn.updateIn {
		assertUsageUpdate(t, in)
	}
}

func TestGetCacheEntryExpiresAtTTL(t *testing.T) {
	s, _, k, clocks := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	clocks.advance(testCacheTTL)
	mustGet(t, s, fromKMS)
	assertKMSCalls(t, k, 2)
}

func TestGetCacheHitDoesNotExtendExpiry(t *testing.T) {
	s, _, k, clocks := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	clocks.advance(testCacheTTL / 2)
	mustGet(t, s, fromCache)
	clocks.advance(testCacheTTL / 2)
	mustGet(t, s, fromKMS) // the TTL is counted from the KMS decrypt
	assertKMSCalls(t, k, 2)
}

func TestGetCacheEntryExpiresWhenOnlyTheWallClockPassesTTL(t *testing.T) {
	// A suspend: the monotonic clock stops, the wall clock keeps going.
	s, _, k, clocks := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	clocks.now.wall = clocks.now.wall.Add(testCacheTTL)
	mustGet(t, s, fromKMS)
	assertKMSCalls(t, k, 2)
}

func TestGetCacheEntryExpiresWhenTheWallClockIsSetBack(t *testing.T) {
	s, _, k, clocks := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	clocks.now.wall = clocks.now.wall.Add(-time.Hour)
	clocks.now.mono += testCacheTTL
	mustGet(t, s, fromKMS)
	assertKMSCalls(t, k, 2)
}

func TestGetCacheMissesWhenCredentialOrKeyVersionChanges(t *testing.T) {
	otherCredential := base64.StdEncoding.EncodeToString(append(slices.Clone(testIV), bytes.Repeat([]byte("x"), 32)...))
	for name, opt := range map[string]itemOption{
		"credential":  withCredential(otherCredential),
		"key-version": withKeyVersion(testKMSKeyName + "/cryptoKeyVersions/2"),
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k, _ := newCachingTestStore(t, testItem())

			mustGet(t, s, fromKMS)
			dyn.item = testItem(opt)
			mustGet(t, s, fromKMS)
			assertKMSCalls(t, k, 2)
			// The new ciphertext's entry replaced the old one.
			mustGet(t, s, fromCache)
			assertKMSCalls(t, k, 2)
		})
	}
}

func TestGetCacheEntryIsDroppedWhenItemCantBeReturned(t *testing.T) {
	for name, tc := range map[string]struct {
		item    map[string]types.AttributeValue
		wantErr error
	}{
		"missing":              {nil, ErrNotFound},
		"disabled":             {testItem(disabled()), ErrNotFound},
		"no-credential":        {testItem(without("credential")), ErrNotFound},
		"malformed-enabled":    {testItem(with("enabled", &types.AttributeValueMemberS{Value: "true"})), ErrDecryption},
		"malformed-format":     {testItem(withFormatVersion("2")), ErrDecryption},
		"disallowed-key":       {testItem(withKeyVersion("projects/p/locations/global/keyRings/r/cryptoKeys/other/cryptoKeyVersions/1")), ErrDecryption},
		"malformed-ciphertext": {testItem(withCredential("not base64!")), ErrDecryption},
	} {
		t.Run(name, func(t *testing.T) {
			s, dyn, k, _ := newCachingTestStore(t, testItem())

			mustGet(t, s, fromKMS)
			dyn.item = tc.item
			got, err := s.get(context.Background(), testKey)
			if !errors.Is(err, tc.wantErr) || got != (Result{}) {
				t.Fatalf("get = %+v, %v; want a zero Result and %v", got, err, tc.wantErr)
			}
			// Restoring the item calls KMS again.
			dyn.item = testItem()
			mustGet(t, s, fromKMS)
			assertKMSCalls(t, k, 2)
		})
	}
}

func TestGetCacheEntryIsDroppedAfterDecryptionFailure(t *testing.T) {
	s, dyn, k, _ := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	// A changed ciphertext misses the cache, and its decryption fails.
	dyn.item = testItem(withKeyVersion(testKMSKeyName + "/cryptoKeyVersions/2"))
	k.resp, k.err = nil, status.Error(codes.InvalidArgument, "Decryption failed")
	got, err := s.get(context.Background(), testKey)
	if status.Code(err) != codes.InvalidArgument || got != (Result{}) {
		t.Fatalf("get = %+v, %v; want a zero Result and the KMS error", got, err)
	}

	// The original item's entry is gone too.
	dyn.item = testItem()
	k.resp, k.err = decryptResponse([]byte(testPlaintext)), nil
	mustGet(t, s, fromKMS)
	assertKMSCalls(t, k, 3)
}

func TestGetCacheIgnoresBadDecryptResponse(t *testing.T) {
	s, _, k, _ := newCachingTestStore(t, testItem())

	resp := decryptResponse([]byte(testPlaintext))
	resp.VerifiedCiphertextCrc32C = false
	k.resp = resp
	if _, err := s.get(context.Background(), testKey); !errors.Is(err, ErrDecryption) {
		t.Fatalf("err = %v, want ErrDecryption", err)
	}
	if len(s.decryptCache) != 0 {
		t.Fatalf("a failed decryption must not be cached, got %d entries", len(s.decryptCache))
	}

	k.resp = decryptResponse([]byte(testPlaintext))
	mustGet(t, s, fromKMS)
	assertKMSCalls(t, k, 2)
}

func TestGetCacheEntryIsDroppedWhenItemIsDisabledDuringTheCall(t *testing.T) {
	s, dyn, k, _ := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	// The cache hit's usage update finds the item disabled.
	dyn.updates = []response{{}, {err: errConditionalCheckFailed}}
	got, err := s.get(context.Background(), testKey)
	if !errors.Is(err, ErrNotFound) || got != (Result{}) {
		t.Fatalf("get = %+v, %v; want a zero Result and ErrNotFound", got, err)
	}
	assertKMSCalls(t, k, 1)

	mustGet(t, s, fromKMS)
	assertKMSCalls(t, k, 2)
}

func TestGetCacheHitIsReturnedWhenUsageUpdateFails(t *testing.T) {
	logs := captureLogs(t)
	s, dyn, k, _ := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	dyn.updates = []response{{}, {err: errThrottled}}
	mustGet(t, s, fromCache)
	assertKMSCalls(t, k, 1)
	if out := logs.String(); !strings.Contains(out, "failed to update usage") {
		t.Errorf("expected a usage warning, got logs:\n%s", out)
	}
}

func TestGetCacheEntriesArePerKeyAndPerStore(t *testing.T) {
	const otherKey = "5b0bd2a4-1d0e-4f43-9a51-9f1cbbd7e2a1"
	s, dyn, k, _ := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	dyn.item = testItem(with("key", &types.AttributeValueMemberS{Value: otherKey}))
	if got, err := s.get(context.Background(), otherKey); err != nil || got != fromKMS {
		t.Fatalf("get(otherKey) = %+v, %v; want %+v, nil", got, err, fromKMS)
	}
	assertKMSCalls(t, k, 2)
	if len(s.decryptCache) != 2 {
		t.Fatalf("expected 2 cache entries, got %d", len(s.decryptCache))
	}

	other, _, otherKMS := newTestStore(t, testItem())
	other.decryptCacheTTL = testCacheTTL
	mustGet(t, other, fromKMS)
	assertKMSCalls(t, otherKMS, 1)
}

func TestGetCacheInsertDropsExpiredEntries(t *testing.T) {
	const otherKey = "5b0bd2a4-1d0e-4f43-9a51-9f1cbbd7e2a1"
	s, dyn, _, clocks := newCachingTestStore(t, testItem())

	mustGet(t, s, fromKMS)
	clocks.now.wall = clocks.now.wall.Add(testCacheTTL) // expired by the wall clock alone
	dyn.item = testItem(with("key", &types.AttributeValueMemberS{Value: otherKey}))
	if _, err := s.get(context.Background(), otherKey); err != nil {
		t.Fatalf("get(otherKey): %v", err)
	}
	if _, ok := s.decryptCache[testKey]; ok || len(s.decryptCache) != 1 {
		t.Fatalf("expected only otherKey's entry, got %d entries", len(s.decryptCache))
	}
}

func TestDecryptItemNeitherUsesNorFillsTheCache(t *testing.T) {
	s, _, k, _ := newCachingTestStore(t, testItem())

	for range 2 {
		got, err := s.decryptItem(context.Background(), testKey, testItem())
		if err != nil || got != testPlaintext {
			t.Fatalf("decryptItem = %q, %v; want %q, nil", got, err, testPlaintext)
		}
	}
	assertKMSCalls(t, k, 2)
	if len(s.decryptCache) != 0 {
		t.Fatalf("decryptItem must not fill the cache, got %d entries", len(s.decryptCache))
	}

	mustGet(t, s, fromKMS)
	if _, err := s.decryptItem(context.Background(), testKey, testItem()); err != nil {
		t.Fatalf("decryptItem: %v", err)
	}
	assertKMSCalls(t, k, 4)
}

func TestParseDecryptCacheTTL(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"":      0,
		"300":   300 * time.Second,
		" 60 ":  60 * time.Second,
		"0.5":   500 * time.Millisecond,
		"600":   600 * time.Second,
		"1e-12": time.Nanosecond,
	} {
		got, err := parseDecryptCacheTTL(value)
		if err != nil || got != want {
			t.Errorf("parseDecryptCacheTTL(%q) = %v, %v; want %v, nil", value, got, err, want)
		}
	}
	for _, value := range []string{"0", "-1", "600.001", "601", "NaN", "Inf", "+Inf", "-Inf", "5m", "abc", " "} {
		if _, err := parseDecryptCacheTTL(value); err == nil || !strings.Contains(err.Error(), "DECRYPT_CACHE_TTL_SECONDS") {
			t.Errorf("parseDecryptCacheTTL(%q) err = %v, want one naming DECRYPT_CACHE_TTL_SECONDS", value, err)
		}
	}
}

func TestNewStoreReadsDecryptCacheTTL(t *testing.T) {
	setValidEnv(t)
	s, err := newStore(context.Background())
	if err != nil || s.decryptCacheTTL != 0 {
		t.Fatalf("newStore with DECRYPT_CACHE_TTL_SECONDS unset = TTL %v, %v; want 0, nil", s.decryptCacheTTL, err)
	}

	t.Setenv("DECRYPT_CACHE_TTL_SECONDS", "300")
	s, err = newStore(context.Background())
	if err != nil || s.decryptCacheTTL != 300*time.Second {
		t.Fatalf("newStore = TTL %v, %v; want 5m0s, nil", s.decryptCacheTTL, err)
	}

	t.Setenv("DECRYPT_CACHE_TTL_SECONDS", "601")
	if _, err := newStore(context.Background()); err == nil || !strings.Contains(err.Error(), "DECRYPT_CACHE_TTL_SECONDS") {
		t.Fatalf("err = %v, want one naming DECRYPT_CACHE_TTL_SECONDS", err)
	}
}

func TestReadClocksSeparatesMonotonicAndWallClock(t *testing.T) {
	a := readClocks()
	b := readClocks()
	if b.mono < a.mono {
		t.Errorf("monotonic clock went back: %v then %v", a.mono, b.mono)
	}
	if a.wall != a.wall.Round(0) {
		t.Errorf("wall reading must not carry a monotonic reading: %v", a.wall)
	}
}
