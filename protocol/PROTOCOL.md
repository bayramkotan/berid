# berid relay protocol, version 1

A relay stores two things for an address: key packages, which others need to start a chat,
and encrypted messages waiting to be collected. Everything is JSON over HTTPS.

Binary values are base64url without padding.

## Address

    base32(SHA-256("berid-address-v1" || Ed25519 public key)[0..20])

lowercase, alphabet `a-z2-7`, always 32 characters. The key `07` repeated 32 times gives
`w6bujvvluqwxo7roxl6dayofhgvr5s3d`.

## Signed requests

Every `POST` carries:

| Header | Value |
|---|---|
| `X-Berid-Key` | public key |
| `X-Berid-Time` | seconds since 1970; at most 300 away from the relay's clock |
| `X-Berid-Nonce` | 16 random bytes; the relay accepts each one once |
| `X-Berid-Signature` | Ed25519 signature of the text below |

    berid-request-v1
    <Host header, lowercase>
    <path, including any prefix>
    <time>
    <nonce>
    <SHA-256 of the body, lowercase hex>

joined with `\n`, no newline at the end. The host is included so that one relay cannot use a
request at another.

## Endpoints

All paths start with the relay's own prefix, if it has one.

| Endpoint | Request | Answer |
|---|---|---|
| `GET /v1/info` | | `{"name", "version", "protocol": 1, "max_wait"}` |
| `POST /v1/keys` | `{"packages": [...], "last_resort": "..."}` | `{}` |
| `POST /v1/claim` | `{"address"}` | `{"package"}` |
| `POST /v1/send` | `{"to", "id", "body"}` | `{}` |
| `POST /v1/poll` | `{"wait": seconds}` | `{"messages": [{"id", "body"}], "keys_left"}` |
| `POST /v1/ack` | `{"ids": [...]}` | `{}` |

* **keys** adds key packages to the caller's address and thereby registers it. The newest 100
  are kept. `last_resort` replaces the previous one if present.
* **claim** hands out the oldest package and deletes it. When none is left it returns the
  last-resort package, which stays.
* **send** stores a message. `id` is 16 random bytes chosen by the sender; sending the same id
  again changes nothing, so a client may repeat after a lost connection.
* **poll** returns the oldest messages of the caller, at most 100, without deleting them.
  If there are none, a relay may hold the request for up to `wait` seconds, but no longer than
  its `max_wait`. A client must pause between polls when `max_wait` is 0.
* **ack** deletes messages of the caller. Clients do this after saving them.

`info` may also contain `asset`, the name of the release file the relay runs, and `source`, the
SHA-256 of that file. Clients compare them with the published files, but must present them as
the relay's own claim.

Errors have a status other than 200 and `{"message": "..."}`. `401` signature, `404` address
not registered, `413` too large, `429` too many requests, `507` mailbox full.

Limits: request 256 KiB, `body` 160 KiB encoded, package 4 KiB encoded, 1000 messages per
mailbox, 30 days.

## Contents of a message

`body` is an `MLSMessage` (RFC 9420): a `Welcome` that opens a chat, or a `PrivateMessage`.
Cipher suite: `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`. The leaf credential is a
`basic` one holding the address, and the leaf's signature key must hash to it. A chat is a
group of exactly two.

The decrypted application data is JSON:

    {"type": "text", "text": "...", "time": 1798546080}

If both people open a chat at the same moment, two groups exist. Both sides then send in the
one whose id is smallest, comparing the ids in their base64url form, and keep reading both.
