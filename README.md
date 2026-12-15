# mailctl

Safe, agent-friendly IMAP/SMTP command line tool for sorting mailboxes. It
lists, shows, moves, marks read, creates folders and forwards to an allow
list. Every command prints JSON on stdout, so scripts and AI agents can drive
it reliably.

**It never deletes mail.** There is no delete command. On servers without the
IMAP `MOVE` extension (iCloud, for example) a move copies the mail and removes
the original only after its copy is confirmed in the target folder, and,
without `UIDPLUS`, only when no other mail in the folder is marked for
deletion (checked right before `EXPUNGE`; see below).

## Installation

With [Rust](https://rustup.rs) installed:

```sh
cargo install mailctl --locked
```

On Linux the build links the system OpenSSL and needs its headers and
`pkg-config` (`libssl-dev pkg-config` on Debian and Ubuntu). Without them,
compile OpenSSL in instead:

```sh
cargo install mailctl --locked --features vendored-openssl
```

There are no prebuilt binaries before 1.0.

## Safety model

- Each account has an **access level**, enforced by mailctl itself (see
  below). A `read` account cannot be changed in any way.

- Every change addresses a mail by UID **and** `--expect`, which is either the
  `Message-ID` or the ten-digit mail reference. If the mail at that UID is a
  different one, nothing happens.
- Every change is read back from the server afterwards (`"confirmed": true`).
  A move of a mail without `Message-ID` is checked only in the source folder
  (the mail is gone there) and reports `"confirmed": false`: it cannot be
  identified in the target.
- Servers without `MOVE`: the mail is copied, the copy is confirmed in the
  target by `Message-ID`, and only then is the original marked `\Deleted` and
  removed. With `UIDPLUS` exactly this mail is removed (`UID EXPUNGE`). Without
  `UIDPLUS` a plain `EXPUNGE` would remove every marked mail in the folder, so
  mailctl refuses the move while any other mail there is marked `\Deleted`,
  and checks again right before `EXPUNGE`; if another client marked one in
  between, it takes its own mark back and reports `partly done` (the copy is
  in the target, the original still in the source). One server round trip
  remains between that check and `EXPUNGE`. Mails without `Message-ID` cannot
  be moved this way, because their copy cannot be confirmed. The copy must be
  a new mail in the target: an existing mail with the same `Message-ID` (a CC
  to yourself and the list copy share one) is never taken as the copy, so a
  retry after an interruption leaves a duplicate rather than losing a mail.
- `--dry-run` checks everything and changes nothing; plans support
  `"dry_run": true`.
- `forward` only sends to addresses in `forward_allowlist`, refuses mails that
  already carry `$Forwarded`, stores a copy in the sent folder and sets
  `$Forwarded` on the original. It refuses folders whose `PERMANENTFLAGS` do
  not allow keywords; a server that sends no `PERMANENTFLAGS` at all counts as
  allowing them (RFC 3501). If the flag still does not stick, the forward is
  reported as `partly done`: do not repeat it.

## Access levels

Each level includes everything below it. New accounts start at `read`.

| Level      | Allows                                                                                                                                         |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `read`     | `folders`, `list`, `show`, `attachments`. Folders are opened with `EXAMINE`, so the server itself rejects changes; reading never sets `\Seen`. |
| `flag`     | + `mark-read`                                                                                                                                  |
| `organize` | + `move`, `create-folder`                                                                                                                      |
| `send`     | + `forward` (to the allow list only), including the copy in the sent folder                                                                    |

Forwarding has its own top level because it is the only action with an
effect outside the mailbox and cannot be undone.

The level is enforced in three places: every command and plan operation
checks it first (also with `--dry-run`); a guard around the IMAP connection
refuses every change above the level even if a code path forgot its check;
and below `send` no SMTP connection is opened at all. A test runs every
changing command, live and as dry run, and every plan operation against a
`read` account and asserts that the mailbox is byte-for-byte unchanged and
that no changing call reached the server.

```sh
mailctl account set-access -a work organize
```

## Mail reference

Each mail gets a stable short reference: the first ten hex digits of a SHA-256
hash of its `Message-ID` (for mails without one: date, sender, subject and
size). The same mail has the same reference in every run, report and account.

```sh
mailctl ref '<abc@example.com>'
```

## Configuration

`~/.config/mailctl/config.toml`, or `--config`, or `$MAILCTL_CONFIG`.
Passwords are never stored in this file.

```toml
forward_allowlist = ["accounting@example.com"]

[[accounts]]
name = "icloud"
access = "read"
user = "alice@icloud.com"
address = "alice@icloud.com"
imap_host = "imap.mail.me.com"
smtp_host = "smtp.mail.me.com"
sent_folder = "Sent Messages"
password = { keychain = "mailctl" }

[[accounts]]
name = "work"
access = "send"
user = "alice@example.com"
address = "alice@example.com"
imap_host = "mail.example.net"
smtp_host = "mail.example.net"
sent_folder = "INBOX.Sent"
password = { keychain = "mailctl" }

[[accounts]]
name = "home"
user = "alice@example.org"
address = "alice@example.org"
imap_host = "mail.example.net"
smtp_host = "mail.example.net"
sent_folder = "INBOX.Sent"
password = { env = "MAILCTL_PASSWORD_HOME" }
```

Host names and sent folders above are examples; check them with
`mailctl folders -a <name>`. IMAP always uses TLS from the first byte, on
`imap_port` (default 993). SMTP uses `smtp_port` (default 587) with
`smtp_security = "starttls"` or `"tls"`; `account add` stores what discovery
found, and without the key port 465 means TLS and any other port STARTTLS.
Folder names that are not valid IMAP modified UTF-7 are left out of listings.
Before storing its copy of a forward in the sent folder, mailctl looks for one
the SMTP server filed itself. Because such a copy can appear with a delay,
`save_sent_copy = false` turns the own copy off completely; `account add` sets
it for Gmail and Microsoft 365, which always file sent mail.

Passwords come from the macOS keychain (`password = { keychain = "<service>" }`;
the item's account is the mailctl account name, so two accounts with the same
login on different servers never share a password) or from an environment variable (`password = { env = "VAR" }`)
for cloud agents and CI. iCloud needs an app-specific password. Items are
keyed by service and account name, so several configuration files that use the
same account names need a keychain service each
(`account add --password-source keychain:<service>`).

```sh
security add-generic-password -s mailctl -a icloud -w
```

## Setting up accounts

```sh
mailctl account add --name icloud --address alice@icloud.com
mailctl account add --name work --address alice@example.com --access organize
mailctl allowlist add accounting@example.com
mailctl account test -a work --smtp
```

`account add` finds the servers automatically, asks for the password without
echo (or reads it with `--password-stdin`), logs in, detects the sent folder
(RFC 6154 `\Sent`, else common names), checks the SMTP login (only for
`--access send`; after raising an account to `send` later, run `account test
--smtp`), stores the password in the keychain and adds the account to the
configuration, keeping comments. `--dry-run` shows the result without writing anything.

Discovery order (like Thunderbird): built-in presets (iCloud, Gmail,
Outlook.com, GMX, WEB.DE, Posteo) → the provider's autoconfig
(`autoconfig.<domain>`, `/.well-known/autoconfig`) → Mozilla ISPDB → DNS SRV
(`_imaps._tcp`, `_submissions._tcp`, `_submission._tcp`) → MX record (ISPDB for
the MX domain, then `<mx>`, `imap.<domain>`, `mail.<domain>`). A candidate is
used only if the TLS handshake succeeds and the certificate is valid for the
host name. `mailctl account discover <address>` shows the result and a trace
of everything that was tried.

DNS answers are not authenticated. If SRV or MX records point to servers
outside the address's domain, `account add` shows them and asks before sending
the password there (RFC 6186 §6); without a terminal it needs `--yes`.
`account discover` lists such servers under `unconfirmed_hosts`.

If nothing usable is found, `account add` falls back to manual entry: in a
terminal it asks for the missing values; without a terminal it fails with the
options to pass (`--imap-host`, `--smtp-host`, `--imap-port`, `--smtp-port`,
`--user`). Values given on the command line always override discovery; with
both `--imap-host` and `--smtp-host` nothing is discovered or asked, and the
ports default to 993 and 587 and the login to the address.

Other account commands: `account test -a NAME [--smtp]`,
`account set-access -a NAME read|flag|organize|send`,
`account set-password -a NAME [--password-stdin]` (checks the login before
storing), `account remove -a NAME [--delete-password]`, and
`allowlist add|remove ADDRESS`.

## Commands

| Command                                                                   | Purpose                                  |
| ------------------------------------------------------------------------- | ---------------------------------------- |
| `accounts`                                                                | Configured accounts                      |
| `folders -a A`                                                            | Folders with delimiter and selectability |
| `list -a A [-f F] [-n 50] [--before UID] [--ndjson] [--all-folders]`      | Mails newest first, paged by UID         |
| `show -a A [-f F] --uid U [--expect X] [--max-chars 4000]`                | Text, recipients, attachments            |
| `attachments -a A [-f F] --uid U [--expect X] --out DIR [--index N]`      | Save attachments into a directory        |
| `mark-read -a A [-f F] --uid U --expect X [--dry-run]`                    | Set `\Seen`                              |
| `move -a A [-f F] --uid U --expect X --to F2 [--mark-read] [--dry-run]`   | Move within the account                  |
| `create-folder -a A NAME [--dry-run]`                                     | Create a folder                          |
| `forward -a A [-f F] --uid U --expect X --to ADDR [--note T] [--dry-run]` | Forward with attachments                 |
| `apply PLAN.json` (or `-`)                                                | Many changes over one connection         |
| `ref MESSAGE-ID`                                                          | Mail reference, offline                  |
| `account discover\|add\|test\|set-access\|set-password\|remove`           | Account setup, see above                 |
| `allowlist add\|remove ADDRESS`                                           | Forward allow list                       |

`attachments` saves the attachments of one mail into `--out` (created if
missing), byte for byte as sent: only the transfer encoding (base64,
quoted-printable) is undone, so a Latin-1 XML invoice stays Latin-1; `--index`
(repeatable, from 1 in the order of `show`) picks single ones. It only reads:
the folder is opened with `EXAMINE` and `\Seen` is not set. File names come
from the mail and are untrusted, so only their last path component is kept,
characters that are not allowed in file names are replaced, leading dots are
dropped and the name is cut to 200 bytes at a character boundary, keeping the
extension; without a usable name the file is called `attachment-N` with an
extension for its type. An existing file is never overwritten: a taken name is
numbered, as in `invoice (2).pdf`, and the number counts toward the 200 bytes.
Files are created readable only by the owner. The JSON lists each saved file
with its path under `saved`. An attachment that cannot be saved (broken
base64, or a full disk) does not stop the others: it is listed under `failed`
with its index and the error, the command exits with 1, and a retry with
`--index` for the failed ones duplicates nothing.

```sh
mailctl attachments -a icloud --uid 1234 --expect 3f9a1c07b2 --out ~/Belege
```

`list` fetches headers in chunks of 500 mails. With `--ndjson` it writes one
JSON object per line (including `folder`) as soon as each chunk arrives, so a
complete listing of a large mailbox can be piped into a file. `--all-folders`
walks every selectable folder; `-n` then applies per folder. UIDs belong to
one folder, so `--before` cannot be combined with `--all-folders`.

```sh
mailctl list -a icloud --all-folders --ndjson -n 1000000 > icloud.ndjson
```

Exit codes: `0` success, `1` some plan operations or attachments failed, `2`
error (the JSON then has an `error` field).

### Plan format

```json
{
  "account": "icloud",
  "folder": "INBOX",
  "dry_run": false,
  "ops": [
    { "op": "create_folder", "name": "Newsletters/New" },
    {
      "op": "move",
      "uid": 1234,
      "expect": "3f9a1c07b2",
      "to": "Work/GitHub",
      "mark_read": true
    },
    { "op": "mark_read", "uid": 1235, "expect": "<id@host>" },
    {
      "op": "forward",
      "uid": 1236,
      "expect": "a1b2c3d4e5",
      "to": "accounting@example.com",
      "note": "Please book"
    }
  ]
}
```

Each operation is independent; failures are reported per operation and do not
stop the rest.

Consecutive `move` operations with the same source folder, target and
`mark_read` run as one batch of up to 200 mails: one `UID STORE`, one
`UID MOVE` (or `UID COPY` and one expunge) and one search per step
instead of one per mail. The safety rules stay per mail: each one is
identified against its `expect` first and only the mails that match are moved;
each copy is confirmed in the target by its own `Message-ID`; and without
UIDPLUS the batch is only expunged if exactly its own mails carry `\Deleted`.
Mails of one batch that share a `Message-ID` (a CC to yourself and the list
copy) cannot be told apart by it: they count as moved only when as many new
copies arrived as there are such mails, otherwise every original stays. A mail
already marked `\Deleted` is not moved, because its copy would carry the mark
and the next `EXPUNGE` in the target could remove it. A UID that appears again
starts a new batch, so the second move sees the first. A mail that fails these
checks fails alone, a server error fails the whole batch. Results keep the
order of the plan.

## Development

Changes follow the organization's
[coding guidelines](https://github.com/Nebensound/coding-guidelines).

The repository is checked, versioned and released by the central
[pipeline](https://github.com/Nebensound/pipeline). Its declaration,
`.nebensound/repo.toml`, names the workspace, checked as Rust, and the crate
in `crates/mailctl`, packaged and published to crates.io; the caller
`.github/workflows/nebensound.yml` is the only workflow. Every pull request
shows `nebensound / Check`, which sums up these jobs:

- the declaration read against the tree, and the version the merge would get;
- the formatting of the Markdown, TOML, YAML and JSON files;
- the Rust check: rustfmt, Clippy with warnings denied, the dependencies held
  to the pipeline's policy with the exceptions in `rust-dependencies.toml`,
  the tests, the documentation, a release build, a build with the oldest
  supported Rust, the 100% coverage gate (see Coverage below) and the tests of
  the packaged crate outside the source tree;
- the build of the crate: packaged once, with the version of the run, and
  tested from its package.

The same checks run locally with the tool `nebensound-repo` of the release the
caller pins (its binaries are attached to each
[release of the pipeline](https://github.com/Nebensound/pipeline/releases)):

```sh
nebensound-repo check        # the declaration against the tree
nebensound-repo run toml .   # likewise markdown, yaml and json
nebensound-repo run rust .   # the whole Rust check, coverage included
```

For a quicker round while working, the steps of the Rust check one by one:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-features
cargo +nightly-2026-11-14 llvm-cov --workspace \
  --fail-under-lines 100 --fail-under-regions 100 --fail-under-functions 100
```

The manifest carries no version: a local build reports `0.0.0`, and the
pipeline writes the version of the run into the manifest before it builds.

Architecture: all decisions live in `service`, `plan` and `cli` and work
against the `MailStore` and `MailSender` traits; tests run them against an
in-memory mailbox (`src/tests/testing.rs`). The adapters in `src/adapters/` only
translate to IMAP, SMTP, files, environment and keychain.

End-to-end tests (`src/tests/e2e.rs`) run the command line through the real
IMAP and SMTP adapters and TLS against scripted servers on local ports
(`src/tests/server/`), with a certificate authority made for each test run.
The IMAP server plays Dovecot, iCloud Mail and a server with nothing beyond
RFC 3501; each profile repeats what the real server answered to the same
commands (capabilities, `LIST` attributes, `PERMANENTFLAGS`, iCloud's header
search that never matches). The SMTP server takes STARTTLS or implicit TLS
and can file what it sends in the sent folder itself, as Gmail and
Microsoft 365 do.

## Coverage

This project requires 100% test coverage of its production code (regions,
lines and functions), measured by the pipeline's Rust check with
`cargo llvm-cov` on the nightly the pipeline pins (only for coverage;
everything else builds with the toolchain of `rust-toolchain.toml`). Test
code lives in `src/tests/`, the unit tests and the fakes
(`src/tests/testing.rs`) alike, and `cargo llvm-cov` does not count files
below a `tests/` folder.

All decisions live in tested modules, including those the adapters need:
`imap_wire` (reading LIST, FETCH, SEARCH, CAPABILITY and SELECT responses,
command completion, flag lists, UID sets, keyword support, mailbox quoting),
`probe` (the SMTP dialog before STARTTLS, handshake classification),
`config::keychain_store_command` and `Secret::from_keychain_output`. The file
handling of the system backend is tested against a temporary directory.

The IMAP and SMTP adapters are covered by the end-to-end tests (see
Development), failure paths included: the scripted IMAP server refuses,
closes or stalls any command on request, and a test checks for every
command of each operation that a refusal or a closed connection there fails
the command line and loses no mail.

Error paths that are handled the same way are written as one `and_then`
chain, not as a row of `?`, so that one tested failure covers all of them.
Failures only the operating system can cause, such as a runtime that cannot
start, are not simulated one by one. Rewriting such a chain with `?` leaves
uncovered regions behind.

What remains are thin wrappers that need the real network (server
discovery), a terminal or the macOS `security` tool. Each is marked
`#[cfg_attr(coverage_nightly, coverage(off))]` directly, with a
`// Coverage:` comment giving the reason. So is `main`, which only hands the
parsed arguments, the system backend and stdout to `cli::run`, the function
the end-to-end tests drive.

- **Risk:** a provider that behaves unlike the scripted profiles. Changes to
  the adapters get a live check against a real account before they are
  merged (see `CONTRIBUTING.md`).

## Versioning

The version describes the command line: its commands, options, configuration
and JSON output. The Rust library in this crate is the implementation of the
command line, not a stable API; it can change in any release.

## Releasing

Every merge into `main` is a release, made by the pipeline: of the repository
always, and of the crate when the merge changes a file in `crates/mailctl`, the
declaration, or the `Cargo.toml` or `Cargo.lock` at the root of the workspace.
So a Dependabot update of the lockfile releases the crate as well. Nobody sets
a version or pushes a tag by hand.

- The version comes from the history, never from a file: the manifest carries
  none, and the pipeline writes the version of the run into the checkout
  before it builds, without committing it. The pull request shows in
  `nebensound / Declare` the version its merge would get.
- The title of the pull request becomes the squash commit on `main`, and its
  [Conventional Commit](https://www.conventionalcommits.org/) type decides the
  step. While the version is below `1.0.0`, `!` after the type (`feat!:`,
  `refactor(store)!:`) or a `BREAKING CHANGE:` footer raises the minor
  version (`0.1.3` → `0.2.0`), and every other change, `feat:` included, the
  patch version (`0.1.3` → `0.1.4`). Every type counts, `docs:` and `ci:` as
  well. From `1.0.0` on, `!` raises the major version and `feat:` the minor
  one. The step to `1.0.0` is taken with `minimum-version` in the declaration.
- After every check passed on `main`, the job `nebensound / Publish` tags the
  commit, `vX.Y.Z` for the repository and `mailctl-vX.Y.Z` for the crate,
  creates their GitHub releases and uploads to crates.io the very file the
  build packaged and tested. It uses Trusted Publishing: a token that lives for the
  one job, in the environment `stable`, and no stored token.
- The releases up to `v0.1.2` were made before the switch. The first releases
  through the pipeline are `v0.1.4` of the repository and `0.1.4` of the crate;
  `0.1.3` has no release.

Settings this relies on, outside the repository's files:

- On crates.io, a Trusted Publishing configuration for `mailctl` that names
  this repository, the workflow file `nebensound.yml` and the environment
  `stable`.
- In this repository, the environment `stable`, limited to the branch `main`.

## Status

Early prototype, not yet tested against real mailboxes at scale.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
