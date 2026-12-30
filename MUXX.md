# muxx

muxx is a mail server forked from [mox](https://github.com/mjl-/mox), the
modern full-featured mail server by Mechiel Lukkien. This file describes what
muxx adds and changes, and how its versions and images work; installation,
configuration and the FAQ are in [README.md](README.md).

## Features

Each feature is off unless configured, except where its setting says
"Always". The release linked is the first that has the feature, and its
release note has the details.

| Feature | Setting | Release |
|---|---|---|
| External MX domains: a domain whose email is received elsewhere, and only sent through this server, see [EXTERNAL-MX.md](EXTERNAL-MX.md) | `ExternalMX` in a domain in `domains.conf`, named `SendOnly` up to muxx-202611260055 | [muxx-202611210226](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611210226) |
| Leave the server's own private IP address out of the Received header | `HidePrivateReceivedIP` in `muxx.conf` | [muxx-202611211643](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611211643) |
| Spam filtering and training with rspamd, see [rspamd/README.md](rspamd/README.md) | `Rspamd` section in `muxx.conf` | [muxx-202611232229](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611232229) |
| rspamd checks without password, so rspamd's greylisting, rate limits, neural network and reputation apply | `CheckURL` in the `Rspamd` section | [muxx-202611260055](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611260055) |
| Shared addresses at external MX domains: aliases whose members send with the alias address | `Aliases` with `AllowMsgFrom` at an `ExternalMX` domain | [muxx-202612040237](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612040237) |
| App passwords: one per device, 16 letters, limited to IMAP, submission and/or the web API, removable one by one, never valid for the web interface. Changing the account password removes them all. Each shows how many mail clients are connected with it now; removing one disconnects only those. Admins can list and remove an account's app passwords too, but not create them | "App passwords" on the account page and on the account's admin page | [muxx-202612162355](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612162355) |
| Passwords only by the normal method over TLS (PLAIN, LOGIN), like the large mail providers: no CRAM-MD5 or SCRAM. Client settings from autoconfig and the Apple profile ask for the normal password; a client set to "encrypted password" or CRAM-MD5 must be switched. CRAM-MD5 and SCRAM secrets stored by mox are deleted when the account is opened: the CRAM-MD5 one alone was enough to log in | Always | [muxx-202612162355](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612162355) |
| Two-factor authentication for webmail and the account page: a code from an authenticator app (TOTP), or one of 10 recovery codes. Once it is on, the account password no longer works for IMAP, submission and the web API: they need app passwords. Turning it on or off ends the account's other sessions and connected mail clients, which log in again. Admins can turn it off for an account | "Two-factor authentication" on the account page | [muxx-202612162355](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612162355) |
| Sessions end when credentials change: a password change, two-factor authentication on or off, a disabled login or a switch to single sign-on ends the account's web sessions and closes its connected mail clients (IMAP, SMTP) and webmail event streams, which log in again under the current rules; a removed app password or TLS client certificate closes only the mail clients using it. An admin can end them all, and also remove all app passwords so devices cannot log in again | "End sessions" on the account's admin page | [muxx-202612162355](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612162355) |
| Admins as accounts: an account with admin rights logs in to the admin pages with its email address, password and second factor, and its rights are checked again on each request. Rights come from the account configuration or from an OpenFGA server. The admin password can be refused, and stays available as emergency login | `Admin` on an account in `domains.conf`; `NoAdminPassword` and `OpenFGA` in `muxx.conf` | [muxx-202612162355](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612162355) |
| Single sign-on with an OpenID Connect provider (e.g. Keycloak, Authentik) for webmail, the account and the admin pages, with admin rights from provider groups. Per domain, single sign-on can be the accounts' second factor: their account password is then refused everywhere, and IMAP, submission and the web API use app passwords. Elsewhere, an account with two-factor authentication on also gives its code after single sign-on | `OIDC` in `muxx.conf`; `LoginOIDC` on a domain in `domains.conf` | [muxx-202612162355](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612162355) |
| Unsubscribe button in webmail for newsletters and mailing lists: a one-click request made by the server, an email to send, or the sender's page | Always, for messages with `List-Unsubscribe` and a verified DKIM signature, except junk | [latest](https://github.com/dwlfrth/muxx/releases/latest) |

Every release, since the first,
[muxx-202611201932](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611201932),
presents itself as muxx (see "Relation to mox") and is published as a
container image (see "Image").

## The name

muxx keeps its roots in mox: the same letters, one vowel apart, and the
second x for mox extended. The rest is a wink to mutt, the mail client whose
motto, "All mail clients suck. This one just sucks less.", every mail server
could borrow.

## Relation to mox

muxx forked from mox on 2026-12-13. Until then it followed mox's main branch;
the last mox change it took is
[b32f0de](https://github.com/mjl-/mox/commit/b32f0de), of 2026-10-27. Since
then muxx changes mox's code as it needs, and takes a fix from mox only by
copying it. muxx is not kept compatible with mox: where it differs, this file
says so. mox's update check, for example, is removed, as it announced mox
releases.

muxx presents itself as muxx: in its version, the SMTP
greeting, the IMAP greeting and ID, the HTTP User-Agent, the command line,
help texts and log messages, the titles of the web interfaces, its own
message and webhook headers (`X-Muxx-*`), its metrics (`muxx_*`), the default
configuration file
(`muxx.conf`), the service files it generates (`muxx.service`,
`muxx.freebsd.rc`), the environment variables `MUXXCONF` and `MUXX_DOCKER`,
and the default system user and home directory (`muxx`, `/home/muxx`).

The Go module is `github.com/dwlfrth/muxx`: Go programs that use muxx's
packages, e.g. the web API client in `webapi`, import them from there. Inside,
`domains.conf`, package directories such as `moxvar`, internal environment
variables and links to mox keep their names.

## Incoming mail

muxx is stricter than mox with mail it receives, after reviews of every path a
received message takes. Each limit and why it exists is in
[DECISIONS.md](DECISIONS.md). What senders and admins can notice:

- **Refused at SMTP:** a message whose header is over 224 KB (554 5.6.0),
  and with 550 5.6.0 one without exactly one From address muxx can parse,
  or repeating a header that may appear only once (Date, From, Sender, Reply-To, To, Cc,
  Bcc, Message-ID, In-Reply-To, References, Subject, Content-Type,
  Content-Transfer-Encoding). A message only for unknown addresses is refused
  before SPF and DKIM are checked.
- **Authentication:** at most 10 DKIM signatures are verified per message, with
  RSA keys up to 8192 bits.
  SPF's `redirect=` counts toward the limit of 10 DNS lookups. Lookups of
  names a sender's DNS lists stop after 10: SPF's `%{p}` macro, the
  reverse-DNS check, and the MX hosts of the MAIL FROM domain. A DNS
  temporary error cancels a DMARC reject only for an identifier aligned with
  the From domain.
- **Spam checks:** a From address the account wrote to, or a From domain with
  a good history, skips the junk filter only when the From is validated
  (aligned SPF or DKIM, or DMARC pass). Likewise, a member's address may post
  to a members-only alias only when validated. The junk filter reads the first 1 MB of a message's
  text, then only words it already knows, and reads a message it cannot
  parse as raw text.
- **Recipients:** addresses of one message that go to the same mailbox are
  delivered once: the same address repeated, the same address with other
  `+tag` suffixes, or addresses that all go to a domain's catchall. The copy
  names the first of them as recipient; To and Cc still list them all.
- **Stored messages:** a header over 256 KB, more than 1000 parts, or an
  encoded embedded message over 20 MB decoded makes muxx store the message
  as one part. IMAP APPEND and REPLACE take messages up to 100 MB, and the
  web import skips larger ones. A message with the Message-ID of another
  joins its thread only with the same subject.
- **Reports:** DMARC and TLS reports are stored up to 10 MB each, a DMARC
  report up to 10,000 records, a TLS report up to 100 policies and 1000
  failure details; up to 100 a day per sending organization; and for all
  senders together, up to 100 MB a day, and 100,000 DMARC records or 1,000
  TLS reports a day. A report over a limit is still delivered to the mailbox.
- **Threads:** at most the last 100 message IDs in `References` are used.
- **Connections:** the limits per address are checked before the TLS handshake.
- **Bounces:** a DSN's delivery-status part is read up to 64 KB, and a DSN
  matches only messages its own account sent.
- **Webhooks** refuse internal addresses (loopback, private, link-local and
  others), unless the URL's host is in `WebhookInternalHosts`.
- **Webmail:** a message's text is shown up to 2 MB, over all its text parts
  together, then cut with a note; an HTML
  part over 10 MB is not shown, only offered for download. Bidi override
  characters show as U+FFFD in the pages, and as `_` in downloaded file
  names, so a file name cannot reverse its extension.

- **Webmail, about the sender:** "HTML with external resources" is remembered per
  From address, but only applied when the From is validated and the message is
  not junk; otherwise the HTML shows without external resources. A warning
  shows when the name in From is that of someone the account wrote to, with
  another address. The message's date shows when it differs more than a day
  from the time received.
- **Aliases:** a member whose own checks refuse a message no longer keeps it
  from the members that accept it: the sender got a temporary error, and each
  retry gave those members another copy. The refusing member gets it in its
  mailbox for rejects, if it has one. A member that is also a recipient by
  itself gets one copy, also when that address is written in another case or
  with a catchall suffix.
- **Size:** the maximum message size is that of the message as stored: a
  message with bare LF line endings could be stored at up to twice the size.
- **Aliases, rejects:** a member's copy in its mailbox for rejects has that
  member's own `X-Muxx-Reason`, not that of the member that accepted the
  message. A member refused for its delivery rate keeps no copy, as without
  an alias.
- **rspamd:** a message uploaded or imported, then marked as junk or not
  junk, trains rspamd with the account's own address as user, where rspamd
  chose one from the message's `To` header. And rspamd's `max_message` should
  be set above muxx's maximum message size, see
  [rspamd/README.md](rspamd/README.md): larger messages skip rspamd.
- **Webmail:** the script with a message's data, loaded by the message
  view, is refused for pages of another origin, such as another subdomain.
- **DKIM and DMARC:** each signature's key lookup has its own 6 seconds:
  signatures of domains with slow DNS, placed first, could make the From
  domain's signature a temporary error, and a message that DMARC should
  reject was delivered. `X-Muxx-Reason` says "dmarc ok" only for a pass,
  otherwise `dmarc <status>, without reject`. A key record with `s=*` is
  accepted, and a signature with a space before a `:` in `h=` or `q=`
  verifies with simple canonicalization.
- **Known senders:** a From that does not validate is treated as a new
  sender for the SPF and reverse DNS checks too, whatever good history its
  address or domain has, and goes to the Introbox with rspamd. A sender
  whose mail never validates and whose SPF result is fail or softfail is
  refused with 451 each time.
- **First-time senders:** the delay before accepting is once per message,
  not per recipient, which made senders with many recipients give up.
- **Rejects:** a message a ruleset accepts into the rejects mailbox
  (`AcceptRejectsToMailbox`) stays there; it was removed at once.
- **Authentication-Results:** a sender's header naming this server is also
  renamed when the name is written with backslashes, or in a header whose
  comments or quotes do not end.
- **Long headers:** a message with a subject or Message-ID over 32 KB can
  be delivered. Subjects are compared for threading on their first 1024
  bytes, and a Message-ID over 998 bytes is ignored.

## Outgoing mail

- **Bcc:** a `Bcc` or `Resent-Bcc` header in a message submitted over SMTP is
  removed, as the webmail and the web API already did: every recipient saw
  it. `sendmail` removes `Bcc` too.
- **DKIM** also signs `List-Unsubscribe` and `List-Unsubscribe-Post` when a
  message has them, which one-click unsubscribe (RFC 8058) requires.
- **Automatic mail:** bounces have `Auto-Submitted: auto-replied`, and DMARC and
  TLS reports `auto-generated`, so automatic responders do not answer them.
- **User-Agent** in messages names muxx (`muxxwebmail` for the webmail), without
  version.
- **Webmail:** "Reply all" asks first when the account's address is not in To or
  Cc, as it reveals a hidden (Bcc) recipient. A reply written while viewing
  the HTML version notes that the quote is from the text version.

## Before login

The same kind of review covered what anyone can reach without logging in.
What clients and admins can notice:

- **Logs:** at level `trace`, what follows SMTP `AUTH <mechanism>`, and IMAP
  `LOGIN` and `AUTHENTICATE`, is `***`: passwords were logged, where the
  documentation promised them only at `traceauth`. A syntax error in such a
  command no longer quotes the line, in the log or the response. Trace lines
  of what a client sends are one per line or literal, not per network read.
- **IMAP:** a connection with a TLS client certificate gets no changes of
  the account, such as new mailbox names, before it logs in.
- **Failed logins:** the limit of failed logins per address is checked before
  each IMAP `LOGIN` or `AUTHENTICATE` and each SMTP `AUTH`, not only when a
  connection opens: past it, the connection is closed. The web API counts an
  attempt before checking the password, and a single sign-on callback counts
  as one until it succeeds.
- **Two-factor codes:** after 10 wrong codes for an account within 15
  minutes, from any address, only recovery codes are accepted until the 15
  minutes have passed, or two-factor authentication is turned off or set up
  again.
- **Request bodies:** autodiscover, and a form read before the session is
  checked (such as `/export`), read at most 64 KB, sent within 30 seconds.
  Autoconfig takes its address from the URL only.
- **Login records:** user agents and login addresses are stored and logged up
  to 256 bytes.
- **HTTP connections:** at most 1000 open per address, and 3000 and 9000 per
  network, except on listener ports with `Forwarded` or `RateLimitDisabled`.
  Behind a proxy, set `Forwarded`.
- **Reverse proxy:** besides ordinary requests, only websockets are forwarded:
  a request to upgrade to another protocol, such as `h2c`, is forwarded as an
  ordinary one.
- **TLS client certificates** that are not accepted get an IMAP `BYE` or an SMTP
  535 or 525 error after the TLS handshake, not a failed handshake.
- **Static files:** with a `StripPrefix` without trailing slash, only whole
  path elements are stripped: `/files../x` is not found.

## After login

What a logged-in user can reach was reviewed the same way:

- **IMAP:** search keys nest at most 100 deep; deeper gets BAD. New mailbox
  names are at most 1000 bytes.
- **Passwords:** a new password is at most 72 bytes, the most bcrypt takes. With
  two-factor authentication on, "Generate password" asks for the code too.
- **Settings:** a ruleset's header field or value cannot contain a line
  break, an account's settings are at most 1 MB as written to
  `domains.conf`, and a request to the account API at most 1 MB. An account
  has at most 100 app passwords, with names up to 256 bytes, and 100 TLS
  public keys. Domain names must be possible in DNS: labels of 1 to 63 bytes.
- **Admin pages:** a report overview stops at 20 MB of reports, with a note. A
  settings change that is refused leaves the running configuration as it was.
  Removing an account ends its logins and removes what it has in the queue:
  messages waiting to be sent are dropped without a bounce, and its history of
  sent messages and webhooks, its suppression list and its hold rules are
  removed. A removal that is refused, as for the postmaster account, changes
  nothing.
- **Import:** an import lists at most 1000 problems. A message from an mbox file
  is stored without the empty line that ends it in the file, and without the
  `Status`, `X-Status` and `X-Keywords` lines, which become its flags and
  labels.
- **Export:** labels are exported too; those that cannot be are listed in
  `errors.txt`. An mbox export writes the time received in UTC, as the import
  reads it, and keeps a message without a line break at its end apart from the
  next.
- **`domains.conf`** is written to a temporary file next to it and renamed
  over it, and read back before that. It is written in place, as before,
  when it is a symlink, when its directory is not writable, or when it
  cannot be replaced, e.g. a file mounted into a container by itself.
- **Webmail:** an account has at most 50 open event streams; a new one closes
  the oldest, whose page shows "Not connected" with a Reconnect button, and
  reconnects when its tab is used again.
- **IMAP:** a session that misses changes, because over 10,000 came at once
  (an import, a large folder marked read), is closed after its command with
  `BYE`, so the mail program connects again and sees the mailbox as it is. It
  stayed open without getting any change, new mail included. A session that
  uses NOTIFY gets `NOTIFICATIONOVERFLOW`, as before. Removed metadata
  (SETMETADATA with NIL) is removed from the database.
- **IMAP:** a FETCH, and a NOTIFY for new messages, takes at most 100
  attributes; more gets BAD. LIST returns a metadata key named several times
  once. APPEND counts a message against the quota as stored, with a CR added
  for each bare LF. REPLACE works in a session that has NOTIFY with
  `selected-delayed`: it could answer NO for a replacement that was saved.
- **Webmail:** "Send and archive thread" for a reply reopened from Drafts
  archives the thread's messages in the mailbox of the message replied to. It
  moved the whole thread, with the replies in Sent and messages in Trash.
- **Import:** a maildir file whose name starts with a time in the future,
  e.g. in milliseconds, gets its time from the message's `Date` header: the
  webmail could not list a mailbox with such a message.
- **Admin pages:** enabling a login again no longer ends the account's
  sessions and connections; disabling it still does.
- **IMAP:** a FETCH, STORE or SEARCH that fails no longer sends EXPUNGE
  before its answer. After any error for a command that ends in a literal
  the client sends without waiting (`{n+}`), the connection is closed, also
  with NOTIFY: the literal was run as commands. A client that does not read
  the answer to SELECT no longer blocks deliveries to the account. `RENAME
  INBOX` with Inbox selected tells the session its messages are gone. With
  NOTIFY, a UID the session was not told about no longer drops the
  connection.
- **Webmail:** dropping on a mailbox only moves messages dragged from the
  same page, so not between two windows. A mailbox named like `Sales,2024`
  opens from its address, which now ends in `,0` without a message.
  Unsubscribe is not offered for a link the browser cannot open. Pasting
  addresses into Reply-To
  works. Files of removed messages are no longer kept until a restart when
  an open webmail missed changes or failed on one. A move or copy no longer
  fails right after another command that failed.
- **Passwords:** a new password that is refused no longer uses up a recovery
  code.
- **Settings:** `FromIDLoginAddresses` only takes the account's own
  addresses. With another account's address there, the configuration
  loaded only some of the times, and now never.
- **Import:** an mbox import stops when cancelled, and a `dovecot-keywords`
  file of bad lines no longer takes memory for each.
- **Admin pages:** a DKIM selector added there can be saved again (its
  expiration was stored as `72h0m0s`, which the page refused, without a
  message), and the catchall address shows as `(catchall)`.

## Outgoing mail

The paths an outgoing message takes were reviewed the same way:

- **Daily limits:** `MaxOutgoingMessagesPerDay` and
  `MaxFirstTimeRecipientsPerDay` count messages sent from the webmail and the
  web API too, not only SMTP submission. A message counts when it is queued,
  also if queueing then fails.
- **Web API:** a multipart request to `Send` is at most twice the maximum
  message size; a form request stays at Go's 10 MB. `Headers` may not repeat a
  header that `Send` sets itself, `MessagePartGet` always answers with content
  type `application/octet-stream`, and requests a browser sends from another
  site are refused.
- **Delivery:** an attempt ends after 30 minutes over all MX hosts, also
  through a relay transport, and the connection is closed then. A server's
  response may have at most 100 lines, and a bounce quotes at most 4 KB of
  it. Encrypted (STARTTLS) sessions no longer fail 30 seconds after STARTTLS,
  which made large messages and slow servers fail.
- **Queue:** hold rules, and the filters of the queue commands and pages, need
  all their conditions to match. A refused recipient's bounce has the response
  for that recipient. The suppression list only counts the account's own
  failures. Webhook URLs are no longer logged, only their host.
- **Reports:** a DMARC report goes to at most 10 addresses per domain.
- **Webmail:** the MTA-STS indicator while writing shows only policies that
  deliveries stored, and "unknown" for a domain with an MTA-STS record whose
  policy no delivery has fetched yet.
- **Attempts:** a message is tried 9 times in about 32 hours, where it was 8
  times in about 16. The notice of a delay comes after the 6th failed attempt,
  about 4 hours after sending, and the attempts that follow are 4, 8 and 16
  hours apart, as the notice says; it said so before too, when they were 2, 4
  and 8.
- **Required TLS:** a server that refuses STARTTLS, where MTA-STS or DANE
  requires it, is tried again later, and the next MX host first: its refusal
  bounced the message at once.
- **Queue:** a message dropped while it is being delivered no longer makes
  the other recipients of that delivery get the message a second time.
- **Suppression list:** an address is matched in lowercase and without a `+`
  suffix. It was also cut at the first `-` and had its dots removed, so a
  failure for `jean-pierre.dupont@…` refused mail to `jean@…` and
  `jean-luc.martin@…`. Entries added before keep their old short form: they
  match only that address now, and can be removed on the account page.
- **Relay transports:** recipients a relay refuses as too many for one
  transaction (452 or 552, or its `LIMITS RCPTMAX`) are sent in the next
  transaction of the same connection, as with direct delivery. They waited
  for the next attempt.
- **TLS reports:** the bounce for an outgoing TLS report that could not be
  delivered is filed as read in the `tlsrpt` mailbox under the postmaster
  mailbox, as for DMARC reports in `dmarc`. It was unread in the Inbox.
- **Stopping:** a delivery or webhook call cut short by a stop of the
  server is not counted as an attempt, and is tried again at once after the
  start; one under way gets about 3 seconds to finish. A TLS or DMARC report
  is no longer sent twice, by a stop or for a domain that is both policy and
  recipient domain.
- **Suppression list:** only a permanent failure with a response of the
  remote server adds an address, not a failure of this server's own.
- **Relay transports:** their connections are counted in
  `muxx_connections_count` and closed at a stop.

## Commands and metrics

- `muxx sendmail` with `-t` takes one recipient, as its help says, and refuses
  more; its error messages do not show the configuration. A flag with its value
  as the next word, e.g. `-f root`, is skipped with that value: the value was
  taken as a recipient, and with `-t` the message was refused unread.
- `muxx export` refuses a directory without `index.db`: it created an empty
  one and exported nothing.
- `muxx_httpclient_request_duration_seconds` also counts MTA-STS fetches
  that failed without a response (`timeout`, `canceled`, `error`, code 0).
- Open connections per address are no longer counted for addresses that have
  none: each address that ever connected stayed in memory until a restart.
- `muxx reassignuids` with a mailbox changes only that mailbox.
- `muxx backup` may write to a directory inside the data directory, and works
  after a backup was restored.
- `muxx queue transport` refuses a transport that is not configured.
- `muxx localserve -initonly` no longer deletes an existing directory when it
  fails.
- Removed, as they were unlisted test commands: `dmarcdb addreport`, `tlsrptdb
  addreport`, `queuefillretired` and `junk play`.
- The `pkg` label of the DNS lookup metrics names the caller, such as `spf` or
  `dkim`; it was
  empty for those.
- `RenewBefore` of an ACME provider is used: how long before it expires a
  certificate is renewed, at most 30 days. mox documents the setting and
  ignores it.
- `muxx_httpclient_request_duration_seconds` has the HTTP status in its `code`
  label and the outcome in `result`; they were swapped.
- `muxx dmarc checkreportaddrs` finds organizational domains as the server
  does when it sends reports, with DNS lookups.
- `muxx backup` includes the files of a junk filter that is no longer
  configured for its account.
- `muxx verifydata` no longer reports removed messages that are still to be
  erased as unknown files and a wrong account size.
- The web API client in `webapi` reads responses up to 16 MB; it stopped at
  3 MB, less than a message can be.

## Versions

Releases are annotated git tags `muxx-YYYYMMDDHHMM`, in UTC, e.g.
`muxx-202611191730`. The tag message is the release note: what the release
changes. Each release also
has a page on the Releases of GitHub and GitLab, made from that note.

A release build shows its release, and the commit and Go version it was built
from, e.g. `muxx 202611191730 (20261119173012-ac22e02…-go1.27.5)`: the time of
the commit in UTC and the start of its hash, with `+dirty` after them for a build
with local changes. Up to `muxx-202612171728` a version number came before them,
`v0.0.18-0.`, which Go counted from mox's last release tag, `v0.0.17`. Up to the
fork, versions read `(mox v0.0.18-…)`.

## Building

As mox, see [README.md](README.md). A release build is made from a commit
with a muxx tag, and carries that tag:

    tag=$(git describe --tags --exact-match --match 'muxx-*') &&
      go build -o muxx -ldflags "-X github.com/dwlfrth/muxx/moxvar.Distribution=$tag"

On a commit without a muxx tag, `git describe` fails and nothing is built. A
binary built with a name other than `muxx-` and a release of letters, digits
and dots refuses to start.

Any other build is a development build, marked as such instead of as a
release, e.g. `muxx dev (20261119173012-531ebb8…-go1.27.5)`:

    go build -o muxx

## Image

Each release is published as a container image for linux/amd64 and linux/arm64
(releases up to `muxx-202612162355`: linux/amd64 only), named after the
release, e.g. `ghcr.io/dwlfrth/muxx:202611191730`, and as `latest`, which moves
with each release. For a server, choose a release: some need an action before
the upgrade, given in their release notes. The image runs `muxx serve` in
`/muxx`, so it expects its configuration in `/muxx/config` and, with the
default configuration, its data in `/muxx/data`.

It is built from `Dockerfile.muxx`, a copy of mox's `Dockerfile`, when a
release tag is pushed. Its standard OCI labels and annotations name the
release, the commit and the license; its build provenance attestation records
the base image by digest. To build it yourself, from a commit with a muxx tag:

    tag=$(git describe --tags --exact-match --match 'muxx-*') &&
      docker build -f Dockerfile.muxx --build-arg DISTRIBUTION=$tag -t muxx:${tag#muxx-} .

## Source

Developed in a private repository and published at
<https://github.com/dwlfrth/muxx>. mox itself is at
<https://github.com/mjl-/mox>.

## License

Like mox, available under the MIT license ([LICENSE.MIT](LICENSE.MIT)), with
the Public Suffix List under the Mozilla Public License 2.0
([LICENSE.MPLv2.0](LICENSE.MPLv2.0)). muxx's changes to mox are under the same
MIT license ([LICENSE.muxx](LICENSE.muxx)). This applies to all muxx
releases and images, including those published before `LICENSE.muxx` was
added. The `licenses` link in the web interfaces lists mox's and its
dependencies' licenses, as in mox; it does not include `LICENSE.muxx`, so
muxx changes nothing in mox's code for it.
