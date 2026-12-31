# berid

An end-to-end encrypted messenger. No phone number, no e-mail, no account: your address is
the fingerprint of your key. The name comes from the *barid*, the postal service of the
early Islamic states.

![A chat in berid, with the proof next to it](site/app-en.webp)

> **Early version.** It has not been audited. Do not trust your safety to it yet.

* Chats of two and groups of up to 32, files of up to 10 MB, replies, reactions, delivery
  and read receipts.
* People who write first have to be accepted, and learn nothing until then.
* English, Turkish and Arabic, light and dark.
* It shows live who can read a chat, where the connection goes, and that the program is the
  one built from this source.

| Part | What it is | Language | License |
|---|---|---|---|
| `desktop` | the app for Windows, Linux and macOS | Rust, plain HTML and JavaScript | Apache-2.0 |
| `crates/berid-core` | identity, encryption, storage, relay client, proof | Rust | Apache-2.0 |
| `crates/berid-cli` | the `berid` command | Rust | Apache-2.0 |
| `server` | `berid-server`, the relay | Go, standard library only | AGPL-3.0 |
| `relay-php` | the same relay in one PHP file, for shared hosting | PHP | AGPL-3.0 |
| `site` | [berid.link](https://berid.link) | HTML | Apache-2.0 |

The interface of the app has no JavaScript dependencies and loads nothing from the network.

## Install

[berid.link](https://berid.link) or the [releases](https://github.com/bayramkotan/berid/releases)
have everything for Windows and Linux, and for macOS when GitHub had a machine to build it.
On Linux the `.tar.gz` fits every distribution with WebKitGTK 4.1: unpack it and run
`./install.sh`.

For the terminal:

```sh
cargo install berid
```

## Use it in the terminal

```sh
berid init                      # make your identity, prints your address
berid name Bayram               # what people you accept see
berid add Veli jqrlb4m2...      # add a contact
berid send Veli Merhaba!        # send a message
berid recv                      # collect new messages
berid chat Veli                 # talk live
berid group new Aile Veli Ayşe  # make a group
berid verify                    # is this the published program, and where does it connect?
berid proof Veli                # who holds keys, and a code to compare
berid backup me.berid           # everything but files, encrypted
```

`berid --help` lists the rest. The passphrase is asked every time, or taken from
`BERID_PASSPHRASE`. `--home FOLDER` (or `BERID_HOME`) keeps a second identity apart. The app and
the command use the same data.

## Proof instead of promises

`berid verify` checks these things live. `--watch` repeats it every minute, and an open
`berid chat` does so by itself and speaks up when something changes.

**Is this program really built from this repository?** GitHub's build service signs every
release file through [Sigstore](https://www.sigstore.dev). The signature names this
repository, the commit and the build, and is entered in a public log that cannot be changed.
Nobody holds a key for it, the author included. berid takes the fingerprint of the program that is
running, fetches the proof, checks it, and asks GitHub whether the version still points to
the same commit.

**Where does my connection go?** berid shows the address it reached, the encryption and the
certificate. It accepts only public certificate authorities, so a company proxy or virus
scanner that opens encrypted traffic is refused and named.

**Is somebody in the middle of my chat?** `berid proof NAME` lists who holds the keys, shows what
the relay really saw, and gives thirty digits to compare with the other person.

What this cannot do:

* A fake berid could print the same screen. Check with a tool that is not berid:
  `gh attestation verify FILE --repo bayramkotan/berid`
* It proves that the program matches the public source, not that the source has no mistakes.
* No server can prove from afar what it runs. A relay says which release file it uses and berid
  compares that, but it stays the relay's word. The encryption does not depend on it.
* A copy made with `cargo install` is compiled on your computer, so there is no proof for it.
  Use the release files if you want one.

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
  through [OpenMLS](https://openmls.tech). The relay cannot read them, and traffic recorded
  today stays unreadable if a key leaks later.
* The keys of a chat are replaced after 50 messages or a day. In a chat of two both sides
  take turns, so somebody who once copied the keys is locked out again. In a group only the
  person who made it does this, which protects less if somebody else's device was copied.
* An address is the hash of a key. If a relay hands out a wrong key, your client refuses it.
* Your keys, contacts and messages are in one file, encrypted with your passphrase
  (Argon2id, XChaCha20-Poly1305). Files lie next to it, each with a key of its own.
* **The relay can see** for whom a message is, when, its approximate size, and the IP address
  it came from. Requests to send are signed with a key made up for that one request, so they
  do not say who wrote. Somebody who watches IP addresses can still guess. In a group, all
  copies of a message arrive together, so the relay can tell who is in it.
* One identity works on one device. A backup moves it; the old device must not go on using it.
* Only the person who made a group can add and remove people. If their device is gone, the
  group cannot be changed any more.
* Nobody can reset a passphrase, and nobody can make others forget a deleted message.

Found a security problem? Please report it privately through
[GitHub](https://github.com/bayramkotan/berid/security/advisories/new).

## Development

`tests/run.sh` runs all tests against both relays. It needs Rust, Go and PHP. The app is a
workspace of its own: `cd desktop && cargo run --release`.
