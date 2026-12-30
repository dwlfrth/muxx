# Decisions

What was decided about muxx and why, with the date, so it is not reopened
without a new reason. The rules that follow from it for daily work are in
[CLAUDE.md](CLAUDE.md), what users notice is in [MUXX.md](MUXX.md). When new
evidence corrects an entry, qualify it in place; do not delete it.

## Decisions

- 2026-12-13: muxx is a fork. The last merge from mox was `b32f0de`
  (2026-10-27). Findings in code that came from mox are muxx's to fix now;
  until they were, staticcheck's SA1019 deprecations in `http/` stayed excluded
  in CI (fixed 2026-12-26, no exclusion left).
- 2026-12-13: mox's update check is removed: it announced mox releases, which
  do not apply to muxx. `CheckUpdates` stays in `muxx.conf` as an ignored
  setting, so configuration files that set it still load.
- 2026-12-13: what only served mox's own project is removed: its website
  (`website/`), its API change lists between releases (`apidiff/`) and its
  release image (`Dockerfile.release`, `docker-release.sh`). Kept, as muxx
  uses them: `test-upgrade.sh` (data of every mox release still opens), the
  integration-test Dockerfiles and `compatibility.txt`.
- 2026-12-13: renaming the Go module (`github.com/mjl-/mox`) and writing
  muxx's name into the texts directly, instead of `moxvar.Rename`, come after
  the auth work, each in its own MR: both touch hundreds of files, and doing
  them first would have meant replaying the uncommitted auth work onto them.
  The module rename was done on 2026-12-17 (see below); the texts remain.
  *Qualified 2026-12-29:* the texts are done too, see that entry.
- 2026-12-29: the version shows the commit without the version number before
  it: `muxx dev (20261221195740-ae3bb69e0589-go1.27.5)`, where it read
  `(v0.0.18-0.20261221195740-…)`. Go counts that number from the newest `v*`
  tag, mox's `v0.0.17`, so it said nothing about muxx and looked like a mox
  version. The time and hash of the commit, `+dirty` and the Go version stay.
  The stamp no longer depends on mox's tags being in the clone. Nothing reads
  the old format: the image workflow checks the release name and `+dirty`, and
  the version in a backup is only compared with the running one.
- 2026-12-29: muxx's name is written in the texts and names directly. The
  renaming at runtime is gone (`moxvar.Rename` and its helpers, the helpers in
  `lib.ts`, the renaming of metrics and page titles), and so is the plain mox
  build that only tests used: a build must be `muxx-` and a release. Output
  was compared before and after: help texts, examples and configuration
  descriptions are the same words. Decided with it:
  - Texts that still said mox to users, because nothing renamed them, say muxx
    now: the IMAP greeting, hints that name a command or `mox.conf` (in
    `verifydata`, the DNS records and the domain checks of the admin pages, the
    comments in the configuration `localserve` writes), the title of the web
    API pages, comments in key files muxx generates, and the documentation
    `gendoc.sh` writes around the help texts.
  - Two help texts named things wrongly after renaming and name them as they
    are again: the directory `mox-localserve` and the account `mox` of
    `localserve`.
  - Comments in described configuration wrap at other places: lines were
    wrapped before renaming, so they came out longer than intended.
  - The name mox stays where it is data or internal: package directories and
    the `pkg=mox` of its logs; `domains.conf`; `/etc/moxsubmit.conf` and
    `moxsubmit.failures`; the `moxversion` file in backups; the environment
    variables `MOX_SOCKETS` and `MOX_FILES` between muxx's own processes; the
    `x-mox-csrf` header between the web pages and the server; the `api` label
    of the web API metrics (`moxadmin`, `moxaccount`, `moxwebmail`), which
    dashboards use; `localserve`'s directory, account and address
    (`mox@localhost`); names of temporary and exported files (`.mox:2,` in a
    maildir export, `From mox` in an mbox); the drag and drop type of webmail;
    links to mox, `mox.example` in examples, and test data.
  - `quickstart` takes its resolver from a variable (`quickstartResolver`), so
    `TestQuickstart` can run it: it writes the first configuration of every
    installation and only the Docker integration test ran it. It still exits
    the program on an error, which ends a test run.
  - Left as is: the pages of the webhook queue and of retired webhooks in the
    admin interface share about 70 lines, spread over the functions. One
    function for both would need a condition at each of about 15 places and
    two filter types, for no shorter code.
  - `mox.service` and `mox.freebsd.rc` are `muxx.service` and
    `muxx.freebsd.rc` in the source, as they were already written by
    quickstart.
- 2026-12-17: the Go module is `github.com/dwlfrth/muxx`, the repository's
  public home, so `go install github.com/dwlfrth/muxx@<commit>` works. Only the
  path changed: package directories (`mox-`, `moxvar`, `moxio`, ...) keep their
  names. The release build's `-ldflags -X` names the new path; a wrong path
  there is ignored silently, which the image workflow's version check catches.
  Kept on `github.com/mjl-/mox`: links to mox, and `test-upgrade.sh`, which
  installs mox's old releases. A plain `go build` (`make build`) now writes
  `./muxx`, not `./mox`: `gendoc.sh`, `webapi/gendoc.sh` and
  `test-upgrade.sh` run it, the integration `Dockerfile`s copy it (still to
  `/bin/mox` inside). `gendoc.sh`
  does not stop on errors, so a missing binary shows only as emptied
  generated docs, which CI's `git diff --exit-code` catches.
  *Qualified 2026-12-29:* it stops now (`set -eu`, and it checks for the
  binary first).
- 2026-12-17: the image is also tagged `latest`, moved by each release: what
  most images offer, for trying muxx. Servers pin a release (`MUXX_RELEASE` in
  `docker-compose.yml`), as some releases need an action before the upgrade.
  `docker/metadata-action` adds `latest` by default for the `type=match` tag
  (`flavor` unset). The docs said "never `latest`" until this was noticed,
  while every release built with that action (since 2026-11-21) moved it.
- 2026-12-17: the image is built for linux/arm64 too, for arm64 servers and
  for docker on Apple silicon. arm64 was built at first and dropped
  (2026-11-21): the whole Go build ran under emulation and took most of each
  run's time, for a platform none of the servers runs. Go now cross-compiles
  (muxx is pure Go). Tests run on amd64 only; the arm64 image is checked by
  running its binary.
- 2026-12-17: behind a reverse proxy (`Forwarded`), the client's address, used
  for rate limits and logs, is the last one in `X-Forwarded-For`, the one the
  proxy in front of muxx adds (`webauth.ForwardedIP`). mox took the first, which
  the client can send itself: a fresh made-up address with each login attempt
  escaped the failed-login limit behind proxies that append, e.g. nginx with
  `$proxy_add_x_forwarded_for`. With several proxies, the one in front of muxx
  must set the header to the client's address.
- 2026-12-17: an incoming message's DKIM signatures are verified up to
  `dkim.MaxVerify` (10), the rest ignored, as RFC 6376 allows: each costs a DNS
  lookup and a hash of the whole body, so a message of 100 MB with hundreds of
  signatures from a domain with a key for every selector kept a CPU busy for
  the minute of the verification timeout, which only limits the DNS lookups.
- 2026-12-17: webhooks refuse internal addresses (loopback, private,
  link-local, multicast, unspecified, 100.64.0.0/10), checked when connecting,
  after DNS, unless the URL's host is in `WebhookInternalHosts`: account users
  set their own webhook URLs, and "Test webhook" shows the start of the
  response, so any account could read services on the server and its network
  (e.g. rspamd's controller, which trusts localhost). A server whose webhooks
  go to an application on the same machine or network lists its host there
  before upgrading: its release note says so.
- 2026-12-18: the web interfaces' API calls before login (`LoginPrep`, `Login`,
  `LoginOIDCEnabled`) take at most 64 KB of request body, sent within 30
  seconds (`webauth.PreLogin`, which also lists those calls), and webmail's
  API at most twice the maximum message size: the API reads each request into
  memory, and one unauthenticated 300 MB request took a server from 41 MB to
  1.37 GB. The read deadline reaches the connection through
  `loggingWriter.Unwrap`.
- 2026-12-19: limits on what an incoming message costs, after a sweep of every
  path a received message takes found 10 to 136 times its size in memory, and
  minutes of CPU:
  - The message parser (`message/part.go`) refuses headers over 256 KB
    (`MaxHeaderSize`, Exchange Online's limit), more than 1000 parts, and
    encoded embedded messages over 20 MB decoded. Such a message is stored
    as a single part, and counted in `muxx_store_parse_limit_hit_total`.
  - SMTP refuses at DATA a message whose header is over 224 KB, for delivery and
    submission alike. That leaves room for the headers muxx adds before
    storing.
  - The junk filter reads the first 1 MB of a message's text, for all its parts
    together. Qualified 2026-12-20: past it, only words the filter already
    knows are kept, as 1 MB of padding before the spam hid it (see below).
  - The webmail does not render HTML parts over 10 MB; they can still be
    downloaded.
  - Values that were built one character at a time are now built in linear
    time. Before, a 1 MB run of text in an HTML part took 40 s to preview.
  Messages stored before these limits keep their parsed structure:
  `MessageParseVersion` is not bumped, since that would reparse every message
  of every account.
- 2026-12-20: limits from a security audit of the same paths, the whole
  codebase:
  - IMAP APPEND and REPLACE take messages up to 100 MB, the SMTP default
    (`appendLimit`, advertised as `APPENDLIMIT`), and the web import skips
    larger messages while copying them: only the account quota limited them,
    which is off by default. The import reads a line longer than 1 MB in
    pieces (`store.CopyImportMessage`, and the mbox reader): it read each
    line whole, and a zip of under 1 MB holding one line of 512 MB took
    1.67 GB. Refusing such lines
    instead made a whole import fail on one attachment encoded without line
    breaks.
  - DMARC reports are stored up to 10,000 records each and 100 per day per
    sending organizational domain (`dmarcdb.AddReport`): anyone whose domain
    passes DMARC can send them, and they are stored outside any quota. Their
    metric labels only take known values, others count as `other`: one report
    added 120,000 metric series. Qualified 2026-12-26: these limits applied after
    parsing, which is where the memory went (see "2026-12-26").
  - TLS reports with negative counts no longer make the metrics panic, which
    dropped the connection and kept the message from being delivered. They are
    stored up to 100 policies and 1000 failure details each, once per domain
    they name (a copy per policy made a report of N policies take N times its
    20 MB), and 100 per day per sending organizational domain.
  - A report over a limit is logged at info, not as an error, as the sender
    chooses it, and delivered to the mailbox unread.
  - The DKIM error reason in Authentication-Results is cut at 100 bytes, and
    quoted values there lose control characters: the error quotes the rest of
    the sender's signature, a 9 KB one made a header line too long to parse,
    and the stored message became a single part.
  - Delivery refuses a message without exactly one From address muxx can parse,
    and one repeating a header that may appear only once (Date, From, Sender,
    Reply-To, To, Cc, Bcc, Message-ID, In-Reply-To, References, Subject,
    Content-Type, Content-Transfer-Encoding), with 550 5.6.0, as submission
    already did for From and as Gmail does. DMARC was skipped for them, while
    clients still showed an address: two From headers, or `ceo@bank.example.`
    with a trailing dot, delivered a forged sender of a `p=reject` domain to
    the Inbox. And DKIM signs the last instance of a header while muxx shows
    the first, so a Subject added above a signed message was shown as signed.
  - `WebhookInternalHosts` also takes `host:port`: a host alone is open on every
    port to every account's webhooks.
  - Ways to hide a message's words from muxx's own junk filter (without rspamd,
    or while it is unreachable), each measured turning spam at 1.000 into 0.500,
    an accept: 1 MB of unknown words before the text clients show, now read past
    by keeping only known words, which costs about 3 s of CPU per 95 MB message;
    a message muxx cannot parse (a line over 8 KB, a missing closing boundary,
    over 1000 parts), now read as raw text; and no Content-Type, now read as
    `text/plain`. The parser reads lines over 8 KB in pieces, except when
    strict, instead of storing the message as a single attachment.
  - The junk filter reads a message's words before opening its database:
    deliveries to an account wait for it at most 5 seconds, and 28 large
    messages from one address made 1 to 6 of 20 ordinary ones get a temporary
    error.
  - The web pages show bidi overrides, embeddings and isolates (U+202A–U+202E,
    U+2066–U+2069) in text as U+FFFD (`formatText` in `lib.ts`), and downloads
    and the attachments zip name files with `_` for them: an attachment named
    `invoice` U+202E `fdp.exe` was shown as `invoiceexe.pdf`. The marks
    (U+200E, U+200F, U+061C), which right-to-left text needs, are kept: they
    cannot reverse Latin text. Message bodies in the text views show U+FFFD
    for them too; stored messages are unchanged.
  Left as is: anyone with a domain can send DMARC and TLS reports about our
  domains, as the RFCs intend; the webmail's HTML sanitizer lets some things
  through (`href=" javascript:"`), which the sandbox and CSP of every message
  view block (qualified 2026-12-27: not for `srcdoc`. Chrome connects for a
  preconnect link in it, and for the `src` of a frame, before CSP blocks loading
  it, which tells the sender the message is opened. Frames and `noscript`, whose
  contents the sanitizer sees as text, are removed since); no limit on all connections together or on a
  connection's lifetime (30 per address, 90 per /26 or /48, 270 per /21 or /32;
  about 76 KB each); and a temporary error for one of several recipients
  becomes a delivery failure notice to the sender, not a retry, as the
  alternative is duplicates.
- 2026-12-20: from a second audit of every path an incoming message takes:
  - A header line ending exactly where the parser cuts a long line into
    pieces (8191 or 8192 bytes, or a multiple of 8192) no longer ends the
    header: muxx saw one From and no Content-Type where clients saw a second
    From, which got around the refusal of repeated headers.
  - Reports are stored up to a limit per UTC day for all senders together:
    100,000 DMARC records and 1,000 TLS reports (`reportday`, shared by
    both; a TLS report counts once per domain it is stored for). They are
    kept forever and anyone can register domains, so the limits per sender
    did not bound the total. A flood can keep that day's legitimate reports
    out of the database; they are still delivered to the mailbox.
  - An incoming DSN matches only messages its account sent: another account's
    address with the same FromID got that account's webhook with the message's
    details, and suppressed its recipient.
  - A message for unknown users only is refused before SPF and DKIM, which
    cost DNS lookups and hashes of the whole body.
  - Aliases take only a validated From (aligned SPF or DKIM, or DMARC pass) as
    a member's: a forged member address posted to members-only aliases, and
    kept the message from that member.
  - A message with the Message-ID of an existing one joins its thread only
    with the same subject, as for references: anyone could add a message to a
    thread, marked read if the thread was muted.
  Left as is: a faked DSN from someone who knows a bounce address can
  suppress that recipient, as with any bounce address scheme; a sender whose
  domain passes SPF can learn which addresses exist from per-recipient
  errors; and each message to a bounce address adds a result to the sent
  message's record, which the delivery rate limits bound.
- 2026-12-20: from a third audit of the same paths, by fuzzing, differential
  parsing and failure injection:
  - A DNS temporary error only keeps DMARC from rejecting for an identifier
    aligned with the From domain (`dmarc.Verify`): a MAIL FROM or DKIM
    signature at the sender's own domain, whose DNS it made fail, turned off
    `p=reject` for any From domain. From mox.
  - A header name with whitespace before the colon (`From : x`) counts as
    that header, as in RFC 5322's obsolete syntax and in DKIM: it was kept
    under another name, so a second From hidden that way got past the
    refusal of repeated headers.
  - Authentication-Results lists at most `dkim.MaxVerify` DKIM signatures
    that failed to parse or that policy refused, and counts the rest: each
    cost the sender nothing, and 1,700 of them made the stored header too
    large to parse.
  Left as is: display names that look like an address, and lookalike
  domains, which DMARC evaluates as the domains they are.
- 2026-12-21: reviews cover all the code on the paths a change or topic
  touches, whether it came from mox or not: since the fork, mox's code is
  muxx's to fix. The reviews up to this date looked at muxx's changes and the
  code they called, which left mox's code on the same paths unreviewed.
- 2026-12-21: from the first such review, of incoming mail, all from mox:
  - A From address the account wrote to, or a From domain with a good
    history, makes a message a known sender only when the From is validated
    (aligned SPF or DKIM, or DMARC pass), as with rspamd: anyone can put such
    an address in From, which skipped the DNSBLs and the junk filter for any
    domain without a DMARC reject policy. Mail from such senders that does
    not validate now goes through the junk filter like a new sender's.
  - Recipients of one incoming message that go to the same place are
    delivered once: the same address, the same account address or alias
    with another catchall suffix, or addresses that all go to a domain's
    catchall destination (for submission, only the same address). A
    message could name an address up to 1,000 times, or 1,000 made-up
    addresses at a catchall domain, each analyzed and stored: 50 times a
    4 MB message took 9.6 s and stored 50 copies. The copy names the first
    of them as recipient (`Delivered-To`, the Received `for`, the webhook's
    `RcptTo`); To and Cc still list them all.
  - SPF's `redirect=` counts toward the limit of 10 DNS lookups, as RFC 7208
    says: a record redirecting to itself recursed until the stack overflowed,
    a fatal error that ended the process, for any sender at the second RCPT
    TO or after DATA.
  - DKIM hashes a message's headers in linear time: the lists of headers by
    name were built by prepending, and 50,000 headers with one name, within
    the header limit, took 16.5 s per signature, for up to 10 signatures.
  - An incoming DSN's delivery-status part is parsed up to 64 KB
    (`dsn.MaxDecodeSize`): every recipient block was parsed and kept, 611 MB
    for one of 50 MB, inside a write to the queue database.
  - Lookups of names the sender's DNS lists stop after 10: the addresses of
    PTR names for SPF's `%{p}` macro, as for the `ptr` mechanism, for the
    reverse-DNS check of each message (`iprev`), and the MX hosts of the
    MAIL FROM domain. A domain whose first 10 MX hosts have no address is
    refused as not accepting mail.
  - SPF looks up no explanation for a failure inside an `include`: the
    include uses only a pass, so the lookups were for text thrown away.
  - The hidden `readmessages` command is removed: a performance test from
    mox that nothing used, whose reading loop copied the thread upgrade's in
    `store/threads.go`.
  - DMARC and TLS reports are stored up to 10 MB each, as JSON, and 100 MB
    per UTC day for all senders together (`reportday`). The limits counted
    reports and records only: one report with a 15 MB field, a few KB
    compressed in the mail, took 45 MB of database, 4.5 GB a day per
    sender. A DMARC report of the 10,000 records allowed is about 5 MB.
  - The webmail shows a text part up to 2 MB, and a bounce's delivery-status
    parts up to 1 MB, then cuts them with a note: past the limit, the message
    could not be opened at all. *Qualified 2026-12-30:* the 2 MB is for all
    text parts of a message together.
  - Left as is: a ruleset's `MsgFromRegexp` matches the From address without
    validation, as in mox; its description now says so. Requiring validation
    would quietly stop matching for existing rulesets. A forged From only
    picks the mailbox, or with `AcceptRejectsToMailbox` turns a refusal into
    delivery there; the options that skip spam checks need a validated
    domain.

- 2026-12-21: from the review of what anyone can reach before logging in, all
  from mox unless noted:
  - The failed-login limit per address is checked before each IMAP `LOGIN`
    and `AUTHENTICATE` and SMTP `AUTH`, which close the connection past it:
    checked only when a connection opened, 30 connections opened before the
    limit could try about 12,000 passwords a day instead of 50. The web API
    counts the attempt before the password check (muxx's): it checked, then
    counted, so concurrent requests all got checked (40 of 40 in the test).
    A single sign-on callback counts until it succeeds (muxx's): each sends
    a code the client chose to the provider.
  - Wrong two-factor codes are limited per account too, 10 per 15 minutes,
    in memory (`store/totp.go`): per address only, 1000 addresses could try
    about 50,000 codes a day, a 14% chance of a match per day. Past it only
    recovery codes are accepted, so whoever has the password can block the
    6-digit codes for 15 minutes, not the login. In memory, as a restart,
    which no client can cause, only clears it, and the database needs no new
    fields. Turning two-factor authentication on or off clears it too: the
    wrong codes were guesses against a secret no longer used.
  - Autodiscover reads at most `webauth.PreLoginMaxBody` within 30 seconds
    (`webauth.LimitBody`), as does `webauth.Check` for a form CSRF token,
    which it reads before the session; autoconfig reads only the URL's
    query. One 200 MB autodiscover request took 859 MB of memory, and a
    300 MB form to autoconfig or the account page's `/export` wrote 300 MB of
    temporary files.
  - Login attempts store and log user agent and login address up to 256
    bytes (`store.CutClientText`): an IMAP ID of 900 KB was stored with each
    failed login, up to 10,000 records per account, kept 30 days.
  - `Accept-Encoding: gzip;q=1` made every response muxx may compress panic
    (web interfaces, static files, forwarded requests), and `gzip;q=0` still
    got gzip: the code indexed the wrong list. Qualified 2026-12-26: the web
    interfaces' own files had a second copy of that code, still broken; there
    is now one (`mox.AcceptsGzip`).
  - A `StripPrefix` without trailing slash strips only whole path elements:
    `/files../secret.txt` served a file next to `Root`, given a
    `PathRegexp` that does not require the slash.
  - A failed fetch of the provider configuration is kept for a minute
    (muxx's): each login waited for its own fetch, up to 30 seconds, one
    after the other. The admin password's bcrypt no longer holds the admin
    session lock, and a bad MTA-STS host is logged at debug, not error.
  Left as is: response times tell existing addresses from unknown ones, as
  SMTP's RCPT already does.
- 2026-12-21: from the review of what a logged-in user can reach, all from
  mox:
  - IMAP search keys nest at most 100 deep (`searchDepthMax`): one command of
    about 3 MB, nested over lines joined by literals, overflowed the stack, a
    fatal error that ended the process for every account.
  - A ruleset's header field may not contain a line break: map keys are
    written to `domains.conf` as they are, so a field with a newline, saved
    from webmail, wrote a file that no longer loaded, and the next start
    failed. Only line breaks: an indent too many in a file written by hand
    makes a key start with a tab, and such files load today. Field names are
    case-sensitive and keys lowercase, so no setting could be added this
    way. Saving (`Conf.DynamicSave`) also reads back what it would write.
  - `domains.conf` is replaced through a temporary file and a rename, so a
    failed write leaves the old file: written in place, a full disk left a
    mix of both. In place still for a symlink, an unwritable directory, or a
    rename that fails (a file mounted by itself); not after a failed write,
    which would fail in place too.
  - An account's settings are at most 1 MB as written (`admin.AccountSave`),
    and a request to the account API at most 1 MB: rulesets were added
    without limit, every save rewrites the whole file, and the API read a
    request of any size into memory. At most 100 app passwords per account,
    names up to 256 bytes (each login that may be one reads them all), and
    100 TLS public keys (all accounts' share a database).
  - At most 50 webmail event streams per account (`sseMaxPerAccount`), the
    oldest closed for a new one: a token is used once, but a new one could be
    fetched for each stream.
  - Webmail reports a refused settings change as the user's error, as the
    account page does: it logged it as a server error.
  Left as is: an import holds the account's write lock and one transaction
  until it ends, so deliveries to the account wait, and with them the rest
  of a message that also goes to other accounts. Committing in batches would
  leave a failed or aborted import half done, where now it changes nothing,
  and only the account's user can start one.
- 2026-12-22: from the review of outgoing mail, all from mox:
  - After STARTTLS, each write gets its own 30-second deadline: the one last
    set on the connection under TLS stayed, so every write failed 30 seconds after
    STARTTLS (measured: a delivery failed at 33 s). Large messages and slow
    servers could not be delivered over TLS, only retried until they bounced.
  - A delivery attempt ends after 30 minutes over all MX hosts, and smtpclient
    closes the connection when a call's context ends (`closeOnDone`): reads
    and writes only had a deadline each, so a server sending a line every 29
    seconds kept one of the queue's 10 delivery slots forever. A relay
    transport gets 30 minutes too: its 60 seconds plus 1 per MB, never applied
    before, would have needed 8 Mbit/s.
  - A server's response has at most 100 lines (`maxResponseLines`), and a
    bounce quotes at most 4 KB of it (`dsnSMTPTextMax`): every line was kept,
    500 MB took 664 MB of memory in 2.6 s, and each bounce, one per recipient,
    quoted all of it twice.
  - Webmail and web API sends count toward the daily limits
    (`Account.SendLimitAdd`, which checks and records in one transaction just
    before queueing): only SMTP submission recorded sends, so the others were
    checked against SMTP's count only (measured: 84 messages through the web
    API with a limit of 30), and concurrent SMTP submissions could all pass
    the check. The webmail test of the limits sent from unknown addresses, so
    never reached them.
  - The web API's multipart requests are at most twice the maximum message
    size: their files were written to temporary files of any size first
    (measured: 300 MB).
  - The webmail's MTA-STS indicator reads stored policies and the DNS record
    only (`mtastsdb.Cached`): it fetched and stored a policy for every domain
    typed, kept 180 days and refreshed daily, outside the sending limits.
  Left as is: queued messages are outside the account's quota and can wait 60
  days with a delayed send, bounded by the daily limits; outgoing TLS reports
  (off by default) go to every address the recipient domain lists, as the RFC
  intends; and a relay with `NoSTARTTLS` sends its password unencrypted, as
  the admin chose.

- 2026-12-26: a review of the whole codebase, mox's code included, for security,
  bugs, dead and duplicate code, complexity, tests and documentation, by topic.
  RFC compliance was a separate review, see 2026-12-27. What changed on purpose,
  and why; from mox unless noted:
  - **Parsing.** Values built one character at a time, or per line, are built in
    linear time (HTML preview: 10 s CPU for 1 MB of `<p>a`; addresses; header
    fields). DMARC and TLS reports are limited while parsing
    (`moxio.CharLimitReader`): a few KB compressed, 20 MB of empty elements,
    took 1.5 GB (DMARC) and 3.7 GB (TLS), from anyone whose domain passes DMARC.
  - **DKIM.** Keys over 8192 bits are refused (`maxRSABits`; 262,144 bits took
    1.45 s per signature), the body is hashed without keeping long lines in
    memory, and the algorithm in metrics is a known one or `other`.
  - **DMARC records.** Values keep their case where it matters: report addresses
    were lower-cased, and `sp=Reject` at the end made a record invalid.
  - **SMTP.** A message that fails to store is answered with an error: with one
    recipient it was answered 250 and lost. `AUTH=+` in MAIL FROM no longer
    panics. The junk filter's database is closed before DNSBL lookups.
  - **Connection limits** for IMAP and SMTP are checked before the TLS
    handshake, and HTTP has one too (1000 open connections per address, 3000
    and 9000 per network), except on ports with `Forwarded` or
    `RateLimitDisabled`: a proxy's connections come from one address.
  - **TLS client certificates** log in after the handshake, not during it: a
    copied certificate, without its key, reset the failed-login limit of the
    address and was logged as a login. So a refused certificate gets an IMAP
    or SMTP error instead of a TLS alert.
  - **Sessions.** Ending sessions takes its lock before the database
    transaction (`(*Account).sessionsClear`); the reverse order could hang every
    web session until a restart (muxx's). And the lock all accounts share is no
    longer held during a database write (`sessionsWriteLock`): one user's import
    stopped the web sessions of everyone until it was done.
  - **Forwarding.** Only websockets are forwarded as `Upgrade`: any other value,
    e.g. `h2c`, opens a connection to the backend that skips the web handlers.
    `X-Forwarded-*` headers are set after the client's `Connection` header is
    applied, which could strip them.
  - **ACME.** Names muxx does not serve are refused before autocert sees them,
    and are neither logged as errors nor counted as failed requests.
  - **Threads.** At most the last 100 `References` of a message are looked up
    (`maxThreadReferences`), and messages waiting for a parent are kept by
    database ID, so the same-subject rule holds for them too.
  - **Storage.** A failed IMAP move removed the message files of the original:
    IMAP and the web interfaces now share `Account.MessageMove`.
  - **Names.** New mailbox names are at most 1000 bytes, IMAP LIST patterns
    10,000. Domain names follow DNS limits: labels of 1 to 63 bytes, 253 in all.
  - **Queue.** Bounces are delivered before the queue's database transaction,
    and wait at most 5 seconds for a locked account (`accountWaitMax`), once
    while it stays locked, not for each recipient: one user holding their own
    account locked stopped all delivery. A bounce still waiting when the server
    stops is lost. Recipients on the suppression list are refused also when a
    message goes to several at a domain; only the first was checked. Messages
    an admin drops or fails use their own account's webhook. Hold rules and
    filters need all their conditions to match; some matched on any.
    Each refused recipient fails with its own response. Only an account's own
    failures add to its suppression list. Webhook URLs are not logged: they
    can hold credentials.
  - **Reports sent.** At most 10 DMARC report addresses per domain; an external
    address is checked at the domain whose policy names it; a retried TLS
    report keeps its day; addresses that got a DMARC report do not get it again
    when another failed. TLS report addresses stay unlimited (see 2026-12-22).
  - **Web API.** Requests a browser sends from another site are refused.
    `Headers` cannot repeat a header `Send` sets itself.
    `MessagePartGet` answers `application/octet-stream`: an HTML part ran as a
    page of the server.
  - **Passwords** over 72 bytes are refused: bcrypt does not take them. A
    generated password needs the two-factor code, as a chosen one.
  - **Settings.** `Conf.DynamicSave` works on a copy: a refused change could
    leave parts of itself in the running configuration. `mox-/config.go` is
    split into `configstatic.go`, `configdynamic.go` and `configsave.go`.
  - **Root.** Fixing owners and permissions at start, as root, does not follow
    symlinks and skips files with several hard links (`fixpermsDir`), and root
    no longer writes `receivedid.key`: the `muxx` user can write in those
    directories, and could point either at any file.
  - **Removed**, as nothing used them: unlisted commands `dmarcdb addreport`,
    `tlsrptdb addreport`, `queuefillretired` and `junk play`, and parts of the
    `imapclient` package.
  - **Browser code** has tests: `browsertest` runs the web interfaces in a
    headless Chrome, with the Go tests, without a new dependency. Code the
    three interfaces had copies of is in `lib.ts`.
  Left as is, known: a successful login resets the failed-login count of its
  address, so an account holder can keep trying other accounts from there (a
  shared home address would otherwise lock itself out); changing the password
  while logged in does not ask for the current one; admins can read transport
  passwords in the configuration; the configuration directory belongs to the
  `muxx` user while root reads files it names, so a taken-over `muxx` process
  is not fully contained; a logged-in user can spend CPU on searches.
  Kept: `scram`'s server side, used by tests only; `webapi`'s own
  `limitReader`, so the client package has no internal imports; the parsers of
  `mtasts` and `tlsrpt`, each following its own RFC; `quickstart` as one long
  function, a script run top to bottom.

- 2026-12-27: a review of the code against the RFCs it follows, by topic, with a
  test for each fix. The state per RFC is in `rfc/index.txt`. What was decided,
  and what differs from an RFC on purpose; do not report these as findings:
  - **DMARC** follows RFC 9989, 9990 and 9991, which replaced 7489: the
    organizational domain is found with DNS lookups (the tree walk), not with the
    public suffix list. A record at a public suffix without `psd=` says nothing
    about the domains below it (measured 2026-12-27: 1,403 of the 1,416 public
    suffixes with a record have no `psd=y`), and a DNS failure there counts as no
    record. When a message aligns by the old rule but not by the tree walk, and no
    record separates the domains with `psd=`, DMARC fails but the message is not
    rejected for it (`local_policy` in reports). `pct` is still honoured, as
    senders still use it; quarantine is treated as reject, as before; `t=y` means
    the policy is not applied; duplicate tags make a record invalid. Reputation
    keeps the public suffix list. Reports say disposition `none`, not the new
    `pass`; the error report about size, from 7489, is kept. No failure reports.
  - **DKIM.** `rsa-sha1` signatures are a permanent error, and `sha1` cannot be
    chosen for new selectors. Several valid keys at a selector stay a temporary
    error.
  - **Receiving.** A HELO (not EHLO) name that does not resolve is refused; reads
    time out after 30 seconds (the RFC suggests 5 minutes); VRFY and EXPN with an
    address give 501; a line that is too long closes the connection; bare LF is
    accepted as data, except around a dot; without an SPF pass, or with a null
    sender, a message can have one recipient.
  - **Messages.** Go's `net/mail` parses addresses and dates, without some
    obsolete forms (comments or spaces inside an address, source routes, a leap
    second): such a header is shown empty. An unknown Content-Transfer-Encoding is
    not treated as `application/octet-stream`; a multipart without its closing
    boundary is.
  - **Sending.** Delivery is tried 8 times in about 1.5 days (*qualified
    2026-12-29:* that was about 16 hours; it is 9 times in about 32 hours
    now, see that entry) (the RFC suggests 4 to
    5 days), so a sender hears sooner; most waits for a server are 30 seconds. A
    relay without SMTPUTF8 still gets a message with UTF-8 headers: most accept
    it, and refusing would stop mail that arrives now. Relays do not use DANE.
    REQUIRETLS with a failing TLS handshake is retried, not returned at once.
    SCRAM-PLUS with TLS 1.2 without extended master secret fails.
  - **TLS reports** are sent to `mailto:` addresses only.
  - **IMAP.** Fetching a part that one of the messages does not have ends FETCH
    with NO. Group addresses are flattened in ENVELOPE. COPY and MOVE to the
    selected mailbox are refused. `BODY[]` with NUL bytes is sent as is. Patterns
    match Inbox in the case `INBOX` or `Inbox` only. SEARCH with CHARSET is accepted
    with UTF-8 enabled. APPEND of a message with 8-bit headers is accepted without
    UTF-8 enabled: imports have them. SELECT gives HIGHESTMODSEQ only after a
    command that enables CONDSTORE. QUOTAROOT is also sent without a limit.
  - **DNS block lists.** An answer outside 127.0.0.0/8 counts as listed: the health
    check already skips a list that answers for every address.
  - **Bounces received** are used when an optional field is not understood, e.g.
    the `X-Postfix` diagnostic type; the whole report was ignored.
- 2026-12-28: a check of muxx against the advice in "Email explained from first
  principles" (explained-from-first-principles.com/email). The ten differences
  worth fixing are fixed; what users notice is in `MUXX.md`. Decided with it:
  - `Bcc` is removed from submitted messages instead of refusing them: mail
    programs may leave it in, as servers such as Postfix drop it. A signature a
    client made itself over `Bcc` then fails; muxx's own is added afterwards.
  - `List-Unsubscribe` and `List-Unsubscribe-Post` are signed as often as they
    occur, not oversigned like the other headers, and also with a configured
    list of headers: a mailing list that adds its own must not break a
    signature of a message without them.
  - One-click unsubscribe is requested by the server, not the browser, so the
    sender does not learn the user's IP address. The DKIM signature is verified
    again at that moment, as which headers it covered is not stored; with an old
    message whose key is gone, the user is offered the page instead. The sender
    chooses the URL, so internal addresses are refused when connecting, without
    the exceptions of `WebhookInternalHosts`, and redirects are not followed.
  - The warning about a known name compares names of recipients in Sent, now
    stored with each `Recipient` (set for existing ones when an account is first
    opened). It also shows for a contact's new address, and for services that
    send with a person's name: it informs, and does not affect delivery.
  - Left as is: the domain's SPF record with `~all`, lookalike domains, and names
    of recipients, sent as the user has them.
- 2026-12-28: an audit of the whole repository. Decided with it:
  - Removing an account first saves the configuration, which can refuse it (the
    postmaster account), and only then drops its queued messages. They get no
    bounce: the account it would be delivered to is gone.
  - The junk filter also stores words seen for the first time when training one
    message (`Train`), where `TrainDir` skips them. Skipping them there would make
    undoing a training wrong: it cannot tell that a word was not counted, and
    would remove the count of another message. The bloom filter stays, it also
    decides which words of a long text are read (`knownWords`).
  - An mbox export writes the time received in UTC, as the import reads it. Files
    exported before have the server's local time, and are not corrected.
  - An mbox import leaves out the empty line that ends a message in the file,
    and the `Status`, `X-Status` and `X-Keywords` header lines, also from files
    of other programs: they are how an mbox file stores flags, an export writes
    them again, and with them a message changed with each export and import. A
    message without a line break at its end gets one when exported, once.
  - `RenewBefore` of an ACME provider is used now: it was documented, and never
    passed on (in mox too). The certificate library takes at most 30 days, and
    without the setting a third of the certificate's lifetime.
  - `staticcheck` runs with all its checks in CI (`-checks all`), which adds
    the form of comments on exported names. The 68 it reported are fixed;
    several named another type or function than the one they are on.
  - `google.golang.org/protobuf`, which the metrics library needs, is updated
    to v1.36.12: v1.31.0 has GO-2024-2611. muxx's code did not reach it, so the
    scan passed; the update is so that it stays that way.
  - A maildir export writes the letters for flags and labels in ASCII order, as
    the format asks: labels get their letter in the order they first occur.
  - Left as is: a server that stops halfway through removing an account leaves
    what the account has in the queue. The account is gone from the
    configuration first, the queue is cleared in steps after it, and its
    waiting messages are still sent. Finishing it at the next start would need
    a record of removals in progress, for a case that needs a crash in those
    milliseconds; an admin drops the messages by account name.
- 2026-12-29: a round over all dependencies. Updated: `golang.org/x/crypto`
  v0.62.0, `go.etcd.io/bbolt` v1.3.13 (the version mox uses), `golang.org/x/mod`
  and `x/tools`, the public suffix list (2026-12-23), `esbuild` 0.28.2 and
  `typescript` 7.1.2 (the generated JavaScript did not change), and in CI
  `ineffassign` v0.2.0 and `govulncheck` v1.11.0. Already current: Go,
  `staticcheck`, `actionlint`, the actions of the image workflow, `x/net`,
  `x/sys`, `x/text`. Left for a change of their own:
  - mjl's libraries (`bstore`, `sconf`, `sherpa`, `sherpadoc`, `sherpaprom`,
    `sherpats`, `xfmt`) have newer versions than mox itself uses. `bstore` is
    the storage layer: read its changes and run `test-upgrade.sh` first.
  - `bbolt` v1.5, a larger step for the engine under every database file.
  - The Prometheus client (v1.18.0, latest v1.25.0): newer versions can rename
    metrics of the Go runtime, which dashboards use. Compare `/metrics` first.
  - The images of the Docker integration test are on Alpine 3.17.
- 2026-12-29: from an audit of the whole repository, by reading; from mox, except the
  junk filter's reading of messages it cannot parse.
  The 20 findings are fixed. Decided with it:
  - Delivery is tried 9 times, the last about 32 hours after the first
    (waits of 7.5 minutes, doubling), with the delay notice after the 6th.
    It was 8 times in about 16 hours, with the notice after the 5th, while
    the notice named the waits that follow as 4, 8 and 16 hours (they were
    2, 4 and 8), the comments in the code described 9 attempts, and this
    file said 1.5 days. The code now does what the texts said: a server
    that is down overnight and into the next day no longer causes a bounce.
    A sender hears of a final failure 16 hours later than before.
  - An alias member whose own checks refuse a message that another member
    accepts is skipped, and gets the message in its mailbox for rejects like
    any refused message. It was delivered to that mailbox as an ordinary
    unread message, and without such a mailbox the delivery failed for all.
  - An IMAP session without NOTIFY that misses changes is closed, between
    commands or while idle, not during a command: without its response a
    client would repeat an APPEND. Until then it gets no changes, as before.
    Reloading the session's state instead would need the mailbox sent again
    in the middle of any command.
  - A refused STARTTLS is a temporary error also with a 5xx response, like a
    failed handshake: it says something about the host at that moment. With
    TLS not required nothing changes, the plaintext fallback does not look
    at it.
  - For a message muxx cannot parse, the junk filter also reads the raw text
    as quoted-printable, and its base64 lines decoded as one text, whatever
    the length of the lines: three passes over such a message, within the
    same budget. Only the words of encoded parts were
    hidden.
  - Removed IMAP metadata is deleted, not kept as expunged: nothing reads
    such records. Those of a removed mailbox are still kept, with the
    mailbox's own record. Records kept before stay.
  - `make docker` is removed: it built the image of the integration test, with
    mox's paths, as `muxx:dev`. `Dockerfile.muxx` and the image workflow are
    how a muxx image is built.
  - `fixperms` looks for `muxx.freebsd.rc`, the file quickstart writes, not
    `muxx.rc`, which nothing wrote.
  - Left as is: an alias member whose refusal is temporary (an error
    checking its delivery rates, a greylisting by rspamd) does not get the
    message when another member accepts it: the sender gets one answer for
    the alias, and a retry for one member would deliver again to the others.
    It is in that member's mailbox for rejects, if it has one. A message that
    had failed 5 times before the upgrade gets a second delay notice at its
    6th attempt: for the release note. A message dropped during its delivery
    leaves an error in the log about its file, already removed. A message
    with its own `MaxAttempts` gets the delay notice
    after its 6th attempt with the same text; a message dropped during its
    delivery can still get a bounce; `webops.ReadableParts` keeps only the
    last read error of a multipart/alternative; the web API refuses control
    characters below 0x20 in headers and the webmail DEL too; an empty login
    answers "single sign-on login expired".
- 2026-12-30: from an audit of the whole repository, by reading, by area. The
  20 findings are fixed; what users notice is in `MUXX.md`. Decided with it:
  - The suppression list matches an address in lowercase, without a `+`
    suffix (`baseAddress`). mox's key, also cut at the first `-` and without
    dots, was meant for senders of bulk mail, and made one failure refuse mail
    to other people. Entries stored before keep their old key, which now
    matches only the address it spells: they are not converted, as the key
    cannot tell which address it came from when the original is gone.
  - A FETCH takes at most 100 attributes (`fetchAttsMax`): an attribute may
    repeat, and the response for a message is built in memory. The memory a
    command without the limit takes was estimated from the code, not measured.
  - IMAP APPEND counts the stored size against the quota. The 100 MB limit
    (`appendLimit`) stays on the size the client sends, so a message of bare
    LFs can still be stored at up to twice that: the limit is refused before
    the client sends, and a second check after reading would need the
    message dropped in the middle of a command with several.
  - The bounce for a TLS report that failed goes to `<postmaster>/tlsrpt`,
    read. A permanent failure still puts the report address on the
    postmaster account's suppression list, which stops further reports to it
    (`tlsrptsend` checks the list), as intended.
  - A failed MTA-STS fetch is counted in the HTTP client metric, not a domain
    without the `mta-sts` host: most domains have none.
  - `test-upgrade.sh` also opens data written by each muxx release, built
    from the tag in the clone. `gentestdata` writes little of what muxx
    added, so this covers the types and indexes, not every field.
  - Left as is: `LIMITS` names were already matched in any case, as the
    whole EHLO line is upper-cased first (the audit reported them as
    case-sensitive); the function now uses the upper-cased name itself.
    Not looked at, reported as unsure: a web session adding an app password
    without the two-factor code; an `Authentication-Results` header with an
    escaped host name; strict alignment for "validated From"; mailbox
    changes sent to a certificate connection before login; an unsubscribe
    URL the browser rejects; the junk filter's bloom file written in place;
    word search across a buffer boundary with a Kelvin sign; `_private/` in
    the context of a local image build. *Qualified 2026-12-30:* the
    escaped host name, the changes before login and the unsubscribe URL
    are fixed, see the third audit below.
- 2026-12-30: the security audit of 2026-11 (14 findings) was checked again
  against the code: 11 were fixed since, by the reviews above. The three
  left are closed now:
  - rspamd training of a message without `Delivered-To` (uploaded or
    imported) names the first of the account's addresses in sorted order as
    user (`rspamdOwnUser`), as the usual rspamd set-up names the IMAP user.
    Decided otherwise on 2026-11-21 (no user, rspamd's default): rspamd then
    takes the first address of the message's `To` header (its
    `rspamd_task_get_principal_recipient`), which the uploader writes, so with
    `per_user` an account could train another's statistics. An account with
    several addresses trains only the first that way, and adding an address
    that sorts earlier moves such training to it; one without an address
    does not train with such messages.
  - `/msg/<id>/parsedmessage.js` in webmail, a script holding the message,
    is only for the same origin: `Cross-Origin-Resource-Policy: same-origin`,
    and a request whose `Sec-Fetch-Site` says another origin is refused. The
    session cookie is `SameSite=Strict`, which is per site: a page at another
    subdomain could include the script. Only this path: the other `/msg/`
    paths give no script, and message HTML in its sandbox loads its inline
    images from them.
  - A message over rspamd's `max_message` (50 MB by default) is still judged
    by muxx's own checks alone, as decided on 2026-11-21: muxx cannot know
    rspamd's limit, and refusing such mail would refuse legitimate large
    messages. `rspamd/README.md` now says to raise `max_message` above muxx's
    limit (the request is larger than the message: measured on rspamd
    4.3.0, which counts the whole request body and closes the connection
    without a reply once it is over; with `110mb` a 100 MB message is
    checked), with the line in its example configuration. Since 2026-12-20
    muxx's own junk filter reads past padding.
- 2026-12-30: from a third audit of the whole repository: by reading, then
  with a test for each finding (25 of 26 tried were reproduced), the fuzz
  targets and `test-upgrade.sh`. Its 38 findings are fixed, each with a test
  the code before fails, except three by reading (the lock during SELECT's
  writes has a test, the `(catchall)` cell and the alias order have none);
  what users notice is in `MUXX.md`. Decided with it:
  - Each DKIM signature's key lookup has its own 6 seconds
    (`lookupTimeout`; `dkim.MaxVerify` times 6 s is the former minute), for
    every caller of `dkim.Verify`. The SMTP server's one minute for all
    signatures together is gone: signatures of slow domains placed first
    made the From domain's signature a temporary error, which a DMARC
    `p=reject` does not act on, so a forgery was delivered. Hashing the body
    was never bound by that minute, so keeping it next to the new limit
    would have left the same hole. The reason text says "dmarc ok" only for
    a pass; other results without a reject read `dmarc <status>, without
    reject`.
  - A From that does not validate, of an address or domain with validated
    good history, has reputation method "none", no longer "msgfromfull" or
    "msgfromdomain": it gets the SPF (soft)fail refusal, the reverse DNS
    check and, with rspamd, the Introbox, like a new sender. This completes
    the decision of 2026-12-21, which only covered the junk filter. The
    same for a From that does not validate whose good history, of the
    address or its domain, did not validate either: anyone can send such
    mail. A sender that never validates is so judged as a new sender each
    time, and refused (451) while its SPF result is fail or softfail. Bad
    history keeps its method, as it is the reason for a reject.
  - The delay for a first-time sender is once per message, not once per
    recipient: 41 recipients at 15 s each pass the 10 minutes a sender waits.
  - A message a ruleset's `AcceptRejectsToMailbox` accepts into the rejects
    mailbox stays there: the removal by Message-ID after a delivery removed
    the message just accepted with 250.
  - A sender's `Authentication-Results` header is also renamed when its id is
    written with quoted-pairs. When its comments or quotes do not end, it is
    renamed if it names one of our hosts anywhere: the id cannot be read
    then, and a mail client may read it differently. This errs towards
    renaming, also for a quoted string that holds a `(`.
  - DKIM: a key record's `s=*` is accepted (RFC 6376 3.6.1), and whitespace
    before a `:` in `h=` or `q=` of a signature is no longer counted twice in
    what is verified, which failed with simple header canonicalization.
  - Protocol traces of what a client sends are logged by line, where the
    line is read as a command, not by network read: only there is it known
    what holds a password. After SMTP `AUTH <mechanism>`, and after IMAP
    `LOGIN` and `AUTHENTICATE`, the rest is `***` at level trace and shown at
    traceauth, as the configuration's documentation said. Syntax errors of
    those commands no longer quote the rest of the line, in the log or the
    response. Reading at traceauth and logging again at trace, the first
    plan, logs each line twice at traceauth: `mlog` does not tell the
    configured level. Accepted with it: bytes that come with a command line
    and are no command (data sent early, in SMTP) are not traced, a line
    that is too long is not traced, and IMAP's detection of the two commands
    is looser than its parser, so it may mask a line without a password.
  - IMAP: a command that fails sends no pending changes before its BAD or
    NO, also a failed SELECT; they come with the next command. An EXPUNGE
    before the NO of a FETCH, STORE or SEARCH moves the sequence numbers the
    client is about to use again.
  - IMAP: after any error, BAD or NO, for a command line that ends in a
    non-synchronizing literal (`{n+}`) the server did not read, the
    connection is closed, also in a session with NOTIFY: the literal would be
    read as commands. A NO after the literal was read keeps it open. The
    check is still the end of the last line, so a line that only ends in
    `+}` closes it too, as a syntax error already did.
  - IMAP SELECT and EXAMINE build their response in memory while the account
    lock is held, and write it after: a client that does not read kept the
    lock, and with it all deliveries to the account. Accepted, and marked
    `shortcut:`: with QRESYNC that is about 60 bytes per changed message.
    NOTIFY SET with STATUS applies pending changes after the lock, as APPEND
    does.
  - IMAP `RENAME INBOX` also sends its changes to the session that renames:
    with Inbox selected it kept showing the moved messages.
  - IMAP with NOTIFY without message events for the selected mailbox:
    messages the session was not told about count as absent for UID FETCH
    with CHANGEDSINCE, EXPUNGE and UID REPLACE, where the connection was
    dropped. UID REPLACE of such a message answers NO, also without NOTIFY.
  - A connection with a TLS client certificate without preauth gets no
    changes of the account before it logs in, and those from before the
    login are dropped then, not sent: the client has no state to apply them
    to. Until it logs in or closes, it holds the references of removed
    messages, as any open session does.
  - The queue: an attempt that a graceful stop cuts short, without a
    response from the remote server, is not counted and the message is tried
    again at once after the start (`undoAttempt`; the same for a webhook). A
    kill still counts as an attempt. Deliveries run on `mox.Context`, which
    ends about 3 seconds after `mox.Shutdown`, so a transaction that is under
    way can finish; a relay transport's connection is registered with
    `mox.Connections`, so it is in `muxx_connections_count` and closed at the
    stop.
  - The suppression list only gets an address for a permanent failure with a
    response line of the remote server. A failure of our own, such as a
    refused connection or a full disk, has no line and no longer adds it.
  - TLS reports: a report for a policy domain that is also a recipient
    domain was sent twice, to the same address; DMARC reports: one cut
    by a stop after it was queued is marked as sent, where it was sent again
    at the next start.
  - `FromIDLoginAddresses` must be addresses of the account itself: another
    account's address was accepted, as the check used the addresses of all
    accounts prepared so far. A configuration with such an entry no longer
    loads. Before, it loaded or not by the order of a Go map, at each start
    and each save: 131 of 1000 loads with three accounts, measured. So no
    working server has such an entry, and nothing is done for an upgrade.
  - `SubjectBase`, the subject messages are threaded by, is cut at 1024
    bytes at a character boundary (`subjectBaseMax`), and a Message-ID over
    998 bytes, the longest a header line may be, counts as none: either over
    about 32 KB did not fit a database index key, and the message could not
    be delivered. Messages stored before keep their value, so one with a
    longer subject no longer matches a new message by its subject; by
    `References` it still does.
  - A new message whose ID already has a file takes the next ID and leaves
    the file (`MessageAdd`): the audit's finding, a later message taking
    over the file of a transaction that was rolled back, was not reproduced,
    as `ensureNextMessageID` and the caller's clean-up cover it. Kept, as
    `MessageInsert`, for every message that gets a new file: a delivery, the
    expunged copy `MessageMove` leaves, and IMAP COPY. A command that fails
    (IMAP APPEND, REPLACE, COPY and MOVE, the webmail, an import) removes
    its files after its transaction is rolled back and the account lock
    released; until then the next command got the same ID from the database
    and failed on the file. With the skip that late removal is harmless, so
    the clean-ups stay where they are.
  - A new password is checked for its form (`store.CheckPassword`) before
    the two-factor code: a password that was refused had used up a recovery
    code.
  - `muxx verifydata` knows expunged messages that are still to be erased
    (`MessageErase`): it reported their files as unknown and the account's
    size as wrong. Tested in place, not on a backup, which has no such files.
  - The webmail shows 2 MB of text per message, over all its text parts,
    not per part. Messages dropped on a mailbox are those dragged in the
    same page (`draggedMessages`), not what the drag's data names, which any
    page can write; dragging between two webmail windows no longer works. A
    mailbox or search whose name ends in `,<digits>` gets `,0` in the address
    without a message; an old link such as `#Sales,2024` is still read as
    message 2024 in `Sales`. Unsubscribe tests a link with `new URL` in a
    `try`, not `URL.canParse`, which older browsers lack.
  - A DKIM selector added on the admin page stores `72h`, not Go's
    `72h0m0s`, which the page could not read back; the page reads both now.
  - The web API client (`webapi/client.go`) reads responses up to 16 MB, as
    a message can be larger than the 3 MB it stopped at.
  - Smaller, as found: a `dovecot-keywords` file in an import stops after 10
    bad lines; `ThreadSubject` removes all leading `[blob]`s in one round
    (10.8 s for 80 KB before); an import of an mbox file checks for its
    cancel per message; a `mailto:` unsubscribe address that is not UTF-8 is
    refused; pasting several addresses into Reply-To leaves them as typed.
  - Left as is, reported by the audit as smaller: strict alignment for a
    "validated From"; a TLS report's bad domain logged as an error; the junk
    filter's untrain drifting past 1 MB; the bloom file written without
    fsync; word search across a buffer boundary with a Kelvin sign; the bias
    in `GeneratePassword`; readers not closed in `fixmsgsize` and
    `ensureparsed`; directory listing links with `:`, `#` or `?`; `UID FETCH
    *` with CHANGEDSINCE returning nothing (reproduced); searches by flag or
    date parsing every message.
  - Not run: `make test-integration` and a scan of the image (no Docker
    daemon at the time). The existing IMAP tests can fail under the race
    detector by their own set-up (`limitersInit` in `startArgsMore` against
    the previous connection's login): seen once, not changed.

## Authentication decisions

Decided 2026-12-04 for the authentication work; reopen only with a new reason.

- Two-factor authentication alone refuses the account password for IMAP,
  submission and the web API, as Google and Apple do: they cannot ask for a
  code. A first version also waited for an app password, which left IMAP open
  with the password alone after enabling it.
- No CRAM-MD5 or SCRAM, decided 2026-12-05, as Google, Apple and Microsoft do
  without them: a challenge mechanism checks one stored secret per account, and
  app passwords mean several. SCRAM was kept at first by giving app passwords
  the account password's salt and trying each; dropping it removed that and
  the password-equivalent CRAM-MD5 secret from the database. TLS protects the
  password. The fields stay in the database types, empty, so a rollback opens
  the database. After a rollback to a build with SCRAM, set the account
  password again before adding app passwords: that build needs its SCRAM salt.
- Changing the account password removes all app passwords, as Google and Apple
  do.
- Admins can list and remove an account's app passwords, not create them: an
  app password is shown once, and only its user should see it.
- Passkeys only through the identity provider (OIDC); the built-in second
  factor is TOTP only.
- `AdminPasswordFile` stays as emergency login; `NoAdminPassword` switches it
  off.
- Single sign-on counts as the second factor, per domain with `LoginOIDC`
  (off by default; it replaced `NoLocalWebLogin`, which only covered the web):
  the account password of such accounts is refused everywhere, IMAP,
  submission and the web API need app passwords, and muxx's own code is not
  asked after a login through the identity provider. It applies to an account
  with any address at such a domain, as the provider selects accounts by any
  address; not by the login address, which could be at another domain, and not
  by the account's default domain, which can be empty. Per domain, so accounts
  without a user at the provider keep working.
- Only `LoginOIDC` makes single sign-on the second factor, decided 2026-12-16:
  an account without it that has two-factor authentication on also gives its
  code after logging in through the identity provider, whose login may lack a
  second factor; otherwise single sign-on would get around the code the user
  turned on. The login at the provider is kept in a cookie signed by the running
  process (`oidcPending`) until the code is given, at most 5 minutes; the page
  asks for it at `#oidc2fa`, and `Login` without username and password takes
  it.
- Sessions end when the credentials change, and an admin can end them ("End
  sessions" on the account's admin page): web sessions, and logged-in IMAP and
  SMTP connections and webmail event streams ("live logins", `store/live.go`),
  which the server closes so clients log in again under the current rules. A
  password change, two-factor authentication on or off, a disabled login or the
  admin end them all, except the user's own session when they did it (the admin
  can remove all app passwords at the same time); a removed app password ends
  only the connections logged in with it (live logins record the app password's
  ID, which also gives the count of connections shown per app password), and
  a removed TLS public key only those logged in with it (they record its
  fingerprint, also through a later EXTERNAL login); a login that checked an
  app password or key just before its removal is ended when it registers, and
  so is one whose check started before the event that ended all of the
  account's logins (a password change during the check could otherwise leave
  it open with the old password, added 2026-12-17); a
  switch to single sign-on refuses password sessions at once (sessions record `ViaOIDC`)
  and closes password connections within 30 seconds, as it is configuration
  without an event. Unlike mox, which keeps connections open when a login is
  disabled. A login disabled
  by editing `domains.conf` by hand leaves connections open until they
  reconnect: checking for it would mean reading the config periodically even
  without single sign-on, which the tests' config reloads race with.
- TLS client certificates keep working with two-factor authentication, like app
  passwords: per-device credentials, added after logging in, removable one by
  one.
- OIDC for the web pages only, no OAUTHBEARER/XOAUTH2 for IMAP and submission:
  iOS Mail cannot do OAuth with a self-hosted server, so app passwords are
  needed anyway.
- Admin rights from the identity provider's groups (`AdminGroups`) end 12 hours
  after the login, decided 2026-12-17: an admin session keeps the groups of its
  login, and its lifetime extends with each use, so someone removed from the
  group at the provider stayed admin while using it. The account's own `Admin`
  and OpenFGA are checked on each use, as before.
- OpenFGA only decides who is admin for now, through `authz.Check`, the one
  place for permission checks, so finer permissions can be added there.
