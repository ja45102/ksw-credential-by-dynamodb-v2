# ksw-credential-by-dynamodb-v2

A small Go library that reads a credential from a DynamoDB table (configured via `TABLE_NAME`) by its
partition key (`key`) and decrypts it with a Google Cloud KMS key. It's the encrypted counterpart of
`github.com/ja45102/ksw-credential-by-dynamodb`, and the Go counterpart of the Python package
`kiongsoftware-credential-by-dynamodb-kms`. Both Go modules can be used in the same program, since they have
different module paths (import one of them under another name, as both packages are called `credential`).

## Install

```sh
go get github.com/ja45102/ksw-credential-by-dynamodb-v2/credential
```

## Usage

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/ja45102/ksw-credential-by-dynamodb-v2/credential"
)

func main() {
	ctx := context.Background()

	res, err := credential.Get(ctx, "<uuid v4 string>")
	switch {
	case errors.Is(err, credential.ErrNotFound):
		log.Fatal("no such credential, or it's disabled")
	case errors.Is(err, credential.ErrDecryption):
		log.Fatalf("malformed or untrusted credential: %v", err)
	case err != nil:
		log.Fatal(err) // DynamoDB or Cloud KMS error
	}

	fmt.Printf("credential=%s from_cache=%t\n", res.Plaintext, res.FromCache)
}
```

`credential.Get` builds its DynamoDB and Cloud KMS clients once, on the first successful call, from the
environment variables below. A failed build is cached for 30 seconds before a later call retries it.

`Get` returns a `credential.Result`:

- `Plaintext` is the decrypted credential. It's empty whenever `Get` returns an error.
- `FromCache` is `true` only when `Plaintext` was taken from the decrypt cache without calling Cloud KMS (see
  "Caching decrypted credentials" below). It's `false` when KMS decrypted the credential, whenever the cache is
  off, and whenever `Get` returns an error.

## Configuration

`credential.Get` requires these environment variables to be set explicitly (except the optional
`DECRYPT_CACHE_TTL_SECONDS`), and returns an error, without building any client, if any of them is missing or
invalid:

| variable | meaning |
|---|---|
| `AWS_ACCESS_KEY_ID` | AWS credentials for the table. |
| `AWS_SECRET_ACCESS_KEY` | |
| `AWS_REGION` | AWS region of the table. |
| `TABLE_NAME` | DynamoDB table to read from. |
| `GCP_SERVICE_ACCOUNT_KEY` | The Google Cloud service account key JSON itself (the key file's contents), not a file path. |
| `ALLOWED_KMS_KEY_NAMES` | Comma-separated CryptoKey resource names whose versions may decrypt credentials. See "Restricting the KMS keys" below. |
| `DECRYPT_CACHE_TTL_SECONDS` | Optional. Unset or empty (the default) turns the decrypt cache off. See "Caching decrypted credentials" below. |

- The service account needs `cloudkms.cryptoKeyVersions.useToDecrypt` (for example, through the
  `roles/cloudkms.cryptoKeyDecrypter` role) on the key.
- Don't keep the key JSON in `GOOGLE_APPLICATION_CREDENTIALS`. Google's client libraries read that variable as
  a file path, so any other Google client in the same process that uses default credentials would fail.

## Behaviour

- `Get` returns `ErrNotFound` if the item doesn't exist, is disabled, or has no credential. It reads the item
  with a strongly consistent read, so a credential that was just disabled or re-encrypted isn't served from a
  stale replica. If the item is disabled or deleted while the credential is being decrypted, it also returns
  `ErrNotFound`, and the usage isn't counted. An enabled item whose `credential` is an empty string doesn't
  count as having no credential: it returns `ErrDecryption`, like any other malformed credential.
- The credential returned is the one read at the start of the call. If the item's `credential` is replaced
  while it's being decrypted, the old value is still returned, as it would be by a call that finished a moment
  earlier. The use is still recorded on the item after the replacement (`lastUsedAt`, `usageCounter`), so a
  `lastUsedAt` later than `updatedAt` doesn't prove that a caller has the new credential.
- It returns an error wrapping `ErrDecryption` if the item is malformed, fails an integrity check, or decrypts
  to bytes that aren't valid UTF-8, or if its `keyVersion` isn't a version of a key in `ALLOWED_KMS_KEY_NAMES`.
  Cloud KMS errors are returned wrapped as they are (use `status.Code(err)` from `google.golang.org/grpc/status`
  to inspect them), not as `ErrDecryption`. When decryption fails, only `lastAccessedAt` is updated, and the
  usage isn't counted.
- An attribute stored with a different DynamoDB type from the one in the table below (for example, `credential`
  as B, or `encryptionFormatVersion` as S) makes the item malformed, and the error names the attribute and its
  type. An attribute holding NULL counts as absent.
- When `Get` records an access without counting a use (for a disabled item, an item without a credential, a
  malformed item, a failed decryption, or an item disabled during the call), it updates only `lastAccessedAt`.
  The update is conditioned on the item existing, so an item deleted while `Get` runs isn't recreated; nothing
  is written or logged in that case. Any other DynamoDB error from that update (for example, throttling, a
  missing `dynamodb:UpdateItem` permission or a `ValidationException`) is logged as a warning through
  `log/slog`'s default logger, with a `reason` attribute that says which case it was, and doesn't change what
  `Get` returns.
- If the usage update's condition fails because the item was disabled or deleted during the call, `Get`
  returns `ErrNotFound`, as described above. Any other DynamoDB error from the usage update is logged as a
  warning and doesn't stop the credential being returned (the use is undercounted in that case).
- `usageCounter` can overcount. If the response to the usage update is lost, the AWS SDK retries the update, and
  the retry counts the use again. If the item is disabled between the two attempts, `Get` returns
  `ErrNotFound` although the use was counted.

## Upgrading from 1.1.x

From 1.2.0, `Get` returns a `credential.Result` instead of the plaintext string. Every caller must change:

```go
// 1.1.x
plaintext, err := credential.Get(ctx, key)
// 1.2.0 and later
res, err := credential.Get(ctx, key)
plaintext := res.Plaintext
```

The errors are unchanged. `DecryptItem` still returns `(string, error)`.

## Caching decrypted credentials

`DECRYPT_CACHE_TTL_SECONDS` is optional, and the cache is off when it's unset or empty. When it's set, `Get` keeps
each credential it decrypts in the process's memory and reuses it instead of calling Cloud KMS again, for up to
that many seconds after the KMS decrypt. This removes most KMS calls. A credential taken from the cache is
returned with `FromCache` set to `true`.

- It must be a number of seconds greater than 0 and at most 600 (10 minutes), for example `300` or `90.5`. Any
  other value makes `Get` return an error, as for the other environment variables.
- The cache is held only in the process's memory. It's never shared with other processes, and never written to
  disk or any other store. Each process calls KMS for its own first use of a credential.
- Every call still reads the item with a strongly consistent read, checks it (including `ALLOWED_KMS_KEY_NAMES`),
  and updates `lastAccessedAt`, `lastUsedAt` and `usageCounter` as without the cache. The cached value is used
  only while the item's `keyVersion` and `credential` are unchanged.
- **Takes effect on the next call:** disabling or deleting the item, and replacing or re-encrypting its credential.
  A disabled, deleted or malformed item, or a failed decryption, also drops the cached value, so re-enabling an
  item normally calls KMS again. A KMS decrypt that another call started before the value was dropped can still
  cache its result when it succeeds. That value is used only while the item's `keyVersion` and `credential` are
  unchanged, and it expires the TTL after that decrypt, like any other cached value.
- **Takes up to `DECRYPT_CACHE_TTL_SECONDS` to take effect:** disabling or destroying the KMS key version (or its
  key), and revoking the service account's decrypt permission. A process that decrypted the credential less than
  the TTL ago keeps returning it until its cached value expires. Using a cached value doesn't extend its lifetime:
  it always expires the TTL after the KMS decrypt. To cut a credential off at once, disable the item.
- The lifetime is measured with both the monotonic clock and the system (wall) clock, and a cached value expires
  as soon as either says the TTL has passed. The monotonic clock stops while the machine is suspended, and the
  wall clock can be set back, so neither alone could guarantee the limit. Time the machine spends suspended
  counts, and setting the clock back doesn't extend the lifetime. Setting the clock forward can only make values
  expire early.
- A paused VM is the exception. Both of its clocks can stop during the pause, and its wall clock stays behind
  after it resumes until it's resynced (for example, by NTP or the guest agent). Until then, a cached value can
  outlive the TTL by up to the length of the pause.
- A call that uses a cached value makes no KMS call, so it can't return a KMS error. Only successful decryptions
  are cached. Two calls that miss the cache at the same time may both call KMS.
- An expired value isn't removed when it expires, only when the cache is next used for it: when `Get` next looks
  up that key, or when a later KMS decrypt (of any key) drops all expired values. Until then the plaintext stays
  in the process's memory, so a process that stops calling `Get` keeps it indefinitely. An expired value is never
  returned.
- `DecryptItem` always calls KMS. It neither uses nor fills the cache.

## Item format (`encryptionFormatVersion` 1)

| Attribute | Type | Meaning |
|---|---|---|
| `key` | S | uuid v4 partition key. Also used as the AES-GCM additional authenticated data (UTF-8). |
| `credential` | S | base64(12-byte IV ‖ ciphertext ‖ 16-byte tag), from Cloud KMS `RawEncrypt` (AES-256-GCM). |
| `keyVersion` | S | Full CryptoKeyVersion resource name: `projects/…/cryptoKeys/…/cryptoKeyVersions/N`. |
| `encryptionFormatVersion` | N | `1`. Increment it only when the way `credential` is encoded or decrypted changes (for example, the IV/tag layout, algorithm, AAD or base64 encoding), not when attributes this library ignores are added. This library rejects any other value, so writers must not use a new value until a version of this library that supports it is deployed. |
| `enabled` | BOOL | Disabled items return `ErrNotFound`. |
| `createdAt` | S | When the item was created. |
| `updatedAt` | S | When `credential` was last written. It starts as the item's `createdAt`, and is set again whenever the credential is replaced or re-encrypted. `Get` never changes it. |
| `lastAccessedAt`, `lastUsedAt`, `usageCounter` | S, S, N | Updated on each call, as in v1. The usage update is conditioned on `enabled` still being `true`. Times are RFC3339 with milliseconds, in UTC. |

## Restricting the KMS keys

`ALLOWED_KMS_KEY_NAMES` is required. Without it, `Get` would decrypt with whatever `keyVersion` the item names,
as long as the service account can use it. Anyone who can write to the table could then make `Get` return a
value of their choosing: they create a key in a Google Cloud project they control, grant this service account
decrypt on it (Google Cloud doesn't need the service account's consent for that), encrypt their value with the
item's `key` as the AAD, and write the result into the item.

- It's a comma-separated list of CryptoKey resource names, `projects/…/locations/…/keyRings/…/cryptoKeys/…`,
  without a `/cryptoKeyVersions/N` suffix. Whitespace around each entry is ignored. Every version of a listed key
  is allowed, so rotating the key needs no change.
- An item whose `keyVersion` isn't a version of a listed key returns `ErrDecryption` before KMS is called, and
  only `lastAccessedAt` is updated.
- Set it from somewhere the table's writers can't change, such as the app's deployment config. Loading it from
  the table itself, or from any other store those writers can update, defeats the check.
- An empty list, an empty entry (for example, from a trailing comma), or an entry that isn't a CryptoKey
  resource name makes `Get` return an error.

## Writing a credential

Whatever writes items to the table must encrypt each credential exactly this way, or this library can't
decrypt it:

1. Use a Cloud KMS key with purpose `RAW_ENCRYPT_DECRYPT` and algorithm `AES_256_GCM`.
2. Call `RawEncrypt` with the CryptoKeyVersion's full resource name, the plaintext as UTF-8 bytes, and the
   item's `key` (the uuid string, UTF-8 encoded) as `additional_authenticated_data`. Let KMS generate the IV.
3. Store `RawEncryptResponse.name` in `keyVersion`, and set `encryptionFormatVersion` to `1`.
4. Store `base64(initialization_vector + ciphertext)` in `credential`. `RawEncryptResponse.ciphertext` already
   ends with the 16-byte tag. Use standard, padded, unwrapped base64 with no line breaks (Go's
   `base64.StdEncoding`, or `base64 -w0` on Linux). Wrapped output is rejected as invalid base64.
5. Set `updatedAt`. This library doesn't read it, so decryption doesn't depend on it. For a new item, copy its
   `createdAt` value. When you replace or re-encrypt an existing item's credential (for example, with a new key
   version), use the current time. Don't change `updatedAt` when only the usage attributes change.

Because the `key` is the AAD, each ciphertext is tied to the item it was encrypted for:

- A credential encrypted without AAD, or with a different value, fails to decrypt. Cloud KMS returns an error,
  typically `InvalidArgument`.
- Copying a credential to a new item, or changing an item's `key`, requires encrypting it again with the new
  `key`. This stops one item's ciphertext from being moved into another item and decrypting there.

### Checking an item before writing it

A program that writes or migrates items can check that an item decrypts, before it stores it, with
`credential.DecryptItem`:

```go
plaintext, err := credential.DecryptItem(ctx, key, item) // item is a map[string]types.AttributeValue
```

`DecryptItem` makes the same checks as `Get` and decrypts with Cloud KMS, but doesn't read or write the table, so
it records no access and counts no use. Programs that read credentials should call `Get`, so that every use is
counted.

- The item's `key` attribute must be an S equal to `key`, because `key` is the AAD. Otherwise it returns
  `ErrDecryption`.
- It returns `ErrNotFound` for a disabled item or one without a credential, `ErrDecryption` for a malformed item or
  a `keyVersion` outside `ALLOWED_KMS_KEY_NAMES`, and Cloud KMS errors wrapped as they are, as `Get` does.
- It uses the same clients and environment variables as `Get`, including `TABLE_NAME`, although it doesn't use the
  table. The service account needs decrypt on the key.

## Test

```sh
go test ./...
```
