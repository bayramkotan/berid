# berid

An end-to-end encrypted messenger. No phone number, no e-mail, no account: your address is
the fingerprint of your key. The name comes from the *barid*, the postal service of the
early Islamic states.

> **Early version.** 0.0.1 sends text between two people, from the terminal. It has not been
> audited. Do not trust your safety to it yet.

| Part | What it is | Language | License |
|---|---|---|---|
| `crates/berid-core` | identity, encryption, storage, relay client | Rust | Apache-2.0 |
| `crates/berid-cli` | the `berid` command | Rust | Apache-2.0 |
| `server` | `berid-server`, the relay | Go | AGPL-3.0 |
| `relay-php` | the same relay in one PHP file, for shared hosting | PHP | AGPL-3.0 |

## Install

Download a binary from the [releases](https://github.com/bayramkotan/berid/releases), or:

```sh
cargo install berid
```

## Use

```sh
berid init                      # make your identity, prints your address
berid id                        # show the address again
berid add Veli jqrlb4m2...      # add a contact
berid send Veli Merhaba!        # send a message
berid recv                      # collect new messages
berid chat Veli                 # talk live
berid history Veli              # read back
```

The passphrase is asked every time, or taken from `BERID_PASSPHRASE`. `--home FOLDER` (or
`BERID_HOME`) keeps a second identity apart, which is handy for trying things out.

## Run your own relay

A relay keeps encrypted messages until they are collected, for at most 30 days.

**On your own computer or a server:**

```sh
cd server && go build && ./berid-server -listen 127.0.0.1:8787
berid init --relay http://127.0.0.1:8787
```

Outside your own computer a relay needs HTTPS, so put it behind a web server such as Caddy
that keeps the `Host` header, and add `-trust-proxy`.

**On shared hosting:** copy `relay-php/index.php` and `relay-php/.htaccess` to a folder of
your site, for example `public_html/relay`. It needs PHP 8.1 with `sodium` and `pdo_sqlite`.
The database is created next to the web root, not inside it. The relay is then
`https://your.site/relay`.

Both speak the same [protocol](protocol/PROTOCOL.md). People reach each other when they use
the same relay.

## What is protected, and what is not

* Messages are encrypted with [MLS (RFC 9420)](https://www.rfc-editor.org/rfc/rfc9420)
  through [OpenMLS](https://openmls.tech). The relay cannot read them, and traffic recorded today stays
  unreadable if a key leaks later.
* An address is the hash of a key. If a relay hands out a wrong key, your client refuses it.
* Your keys, contacts and messages are in one file, encrypted with your passphrase
  (Argon2id, XChaCha20-Poly1305).
* **The relay can see** who sends to whom, when, the approximate size, and IP addresses. It does not
  store the sender, but you have to take the word of whoever runs it.
* Keys inside a chat are not refreshed yet, so somebody who copies your file and knows your
  passphrase can read what follows.
* There is no backup. If the file or the passphrase is gone, so is the identity.

Found a security problem? Please report it privately through
[GitHub](https://github.com/bayramkotan/berid/security/advisories/new).

## Development

`tests/run.sh` runs all tests against both relays. It needs Rust, Go and PHP.
