# muxx

A fork of [mox](https://github.com/mjl-/mox), developed in a private GitLab
project and published to <https://github.com/dwlfrth/muxx>. Since 2026-12-13
muxx no longer follows mox: any code may be rewritten, and nothing needs to stay
compatible with mox or mergeable into it (see "Decisions"). It is public: no
hostnames, addresses or deployment details here. Anything about the machines
that run muxx lives in the private `dotfiles` repo.

## Remotes

- `origin` fetches from the GitLab project and has **two push URLs**, GitLab
  and GitHub, so every push goes to both. Nothing private belongs in this repo.
  GitLab push options such as `-o merge_request.create` work through it: GitHub
  accepts and ignores them.
- `upstream` is `https://github.com/mjl-/mox.git`, fetch only (push URL
  `DISABLED`), kept to read mox's changes and copy a fix by hand (see
  "Branches").
- Repo-local settings that a fresh clone needs again (they are not in git):
  - `git config remote.origin.pruneTags false`: the global `fetch.pruneTags`
    would otherwise delete upstream's tags on every fetch from GitLab, and
    without `v0.0.17` a build's version stamp becomes `v0.0.0-…`.
  - `git config remote.upstream.pruneTags false`: likewise, every fetch from
    upstream would delete this copy's own tags, which upstream does not have.
  - `echo tmp/ >> .git/info/exclude`: the gates run tests with
    `TMPDIR=$PWD/tmp`, and the `.gitignore` from mox does not cover it.

## Branches

- `main` is muxx. Changes reach it only through a merge request on GitLab.
  GitHub shows `.github/README.md` on the repository page instead of
  `README.md`, muxx's own README (rewritten from mox's at the fork). Its links
  are absolute: the container package page on GitHub renders it too, and
  resolves relative links to `…/tree/…` URLs that do not exist.
- Each change branches from `main`.
- A fix from mox is copied by hand, on a branch from `main`, with
  `git cherry-pick -x <commit>` so the commit names its source. There is no
  merge of `upstream/main`: the last one was `b32f0de`.

## Versions and name

The version scheme and the build command are in `MUXX.md`; it is their only
description. To tag a release on the merged commit on `main`, with the release
note as message, and publish only the tag (to both remotes):
```sh
tag=muxx-$(date -u +%Y%m%d%H%M) && git tag -a "$tag" && git push origin "$tag"
```
`push.followTags` does not help here: `main` itself is never pushed by hand.
Push the tag only once `main`'s GitLab pipeline for the merge commit has
passed: `race` and SAST run only there (see "Gates"), and the tag's
own pipeline runs only `release`. And only once GitHub's `main` has the merge
commit, which arrives through the mirror: `git ls-remote
git@github.com:dwlfrth/muxx.git main` must show it. The image workflow refuses
a tag whose commit is not on `main`.

A feature's MR adds its row to the Features table in `MUXX.md`, linking
[latest](https://github.com/dwlfrth/muxx/releases/latest): the release name
is only chosen at tag time, after the merge. The same MR rewrites each older
row still linking `latest` to the release that now has it (tag notes, `git
tag --contains`), so only the newest feature's row moves with the next release.
Between a merge and its tag, `latest` is the release before, without it.

CI gives each release a page on GitLab's and GitHub's Releases with each
platform's own feature: the tag as title, its message as notes (the `release`
job's `release:` keyword; `gh release create --notes-from-tag` in the image
workflow, after the image push). The note is Markdown there: put `<…>` in
backticks. Neither rewrites an existing release; a page that failed is made by
hand on the tag, as for the two releases tagged before this.

`.github/workflows/muxx-image.yml` builds the image on GitHub: on a release tag
it checks that the tag is annotated, named `muxx-YYYYMMDDHHMM` and on a commit
made on `main` itself (a merge commit, not one of a merged branch), and that
the release was not pushed before (a moved tag must not replace an image),
builds for linux/amd64 and linux/arm64, checks the version of each build
(release named, no local changes, the binary for its platform), and pushes it to `ghcr.io/dwlfrth/muxx:<release>` and
`latest` (see "Decisions"). On any branch, when the image files change, it
only builds, so a change to them is tested before the merge. Go compiles for
both platforms on the amd64 runner (see "Decisions"); only the final stage's
package install and the arm64 version check run under emulation (QEMU).
`Dockerfile.muxx` builds with the Go version CI tests
with (`golang:1.27-alpine`): bump it together with CI's 1.27. The workflow's
actions are pinned by commit, with the version as comment; bump them by hand.
`Dockerfile.muxx.dockerignore` keeps `.git` in the build context for the
version stamp: excluding a tracked file there makes every image report local
changes.

`docker/metadata-action` sets the image's OCI labels, and the same as
annotations on the image and its index: GitHub reads the package description
only from the index, which exists because of buildx's provenance attestation
(the `unknown/unknown` entry, kept: it also records the base image by digest).
The workflow overrides title, url, documentation, authors, vendor and the
description: the release note's first line (the build action takes one value
per line), and a tag without a note is refused. Images up to
`muxx-202611210226` have no metadata.

Every build is muxx: `moxvar.Distribution` defaults to `muxx-dev`, so a build
from a commit without a release tag reads `muxx dev (<version>)` and cannot be
mistaken for a release; a release build sets it to its tag. `<version>` is
the Go build's version stamp of the commit, which Go derives from the newest
`v*` tag, mox's `v0.0.17`. An empty `Distribution` is plain mox, which only
tests use.

Everything muxx calls itself derives from that one build variable, in
`moxvar/distribution.go`. `moxvar.Rename` renames text as written in the code, never text that
contains data (paths, hostnames, passwords with the word mox would change
too). It is applied centrally to help texts, flag descriptions (not their
default values) and log messages, so new texts there follow
automatically; to the comments of the configuration files quickstart writes;
and to quickstart's and a few other printed texts individually, as format
strings before formatting. Go's standard `log` output is not renamed: its
messages carry paths and errors. The web interfaces' page titles are renamed
where they are served (`moxvar.RenameTitle`), their texts through the helpers
in `lib.ts`, including `X-Mox-` header names in fixed examples
(`productHeaders`). A new `X-Mox-` header or `"mox/"` User-Agent should use
`moxvar.HeaderPrefix` and `moxvar.UserAgent`. Generated
documentation (`doc.go`, `config/doc.go`) is muxx: `make build` regenerates it
with the default. Writing muxx's name into the texts directly, and removing
this renaming, is planned after the auth work (see "Decisions").

## Settings outside git

These live in GitLab's and GitHub's settings and are not versioned; they are
the checklist when moving the project, e.g. to a self-hosted GitLab.

- GitLab, protected branch `main`: merge by Maintainers, push by no one, no
  force push.
- GitLab CI/CD configuration file `.gitlab-ci.yml@<group>/muxx:main`: every
  branch runs `main`'s pipeline, which also covered branches from mox, which
  have no CI file.
- GitLab push mirror to GitHub: only protected branches, keep divergent refs.
  Authenticated with a GitHub fine-grained token `gitlab-muxx-push-mirror`
  (this repo only, Contents and Workflows read/write); the mirror stops when
  it expires. Tags are mirrored too, so a release tag pushed to GitLab can
  reach GitHub before the second push URL does. The mirror never deletes
  branches on GitHub, and nothing there needs them once merged. So the clean-up on "merged and
  green" also deletes the merged branch on GitHub, with
  `git push git@github.com:dwlfrth/muxx.git --delete <branch>`: only after the
  ancestry check passes, and only if GitHub's copy, read with `git ls-remote`,
  points at a commit in `origin/main`. A branch GitHub lacks, or one pushed to
  since the merge, is reported, not deleted. This overrides the global rule
  that the clean-up deletes the local branch only.
- GitHub: default branch `main`. Never merge on GitHub; its `main` comes only
  from the mirror.
- GitHub: issues on (the webmail's bug report links lead there), and private
  vulnerability reporting on: `README.md` sends security reports to
  `…/security/advisories/new`.
- GitHub package `ghcr.io/dwlfrth/muxx`: created by the first release, linked
  to the repository by the image's source label. Its visibility is separate
  from the repository's: the package started private and was made public by
  hand, which a new package would need again.
- GitHub ruleset `main: no deletion or force push` on `main`, with an empty
  bypass list: it blocks deleting `main` and rewriting its history, and lets
  normal pushes through, so the mirror is unaffected. A rule that blocks pushes
  (requiring a pull request, restricting updates) would block the mirror too:
  its token acts as the account that owns it, so a bypass for the mirror would
  exempt that account entirely.

## Gates

Build and tests are `.github/workflows/build-test.yml`, from mox, on Go
stable and oldstable with Node 24: `make build` (after `touch */*.ts`, so the
frontend is rebuilt), `TMPDIR=$PWD/tmp make test`, `make fmt` and `git diff
--exit-code`. GitHub Actions runs it, for free, on every push to GitHub,
branches and `main` (through the mirror) included: look there before merging.
GitLab does not repeat it: its `gates` job did, on `main`, until 2026-11-21,
and was dropped as a duplicate; add it back if GitLab is ever used without
GitHub.

To save GitLab compute minutes, which are counted per job: branches run only
`checks` and secret detection; `main` also runs `race` and SAST after the
merge. A
problem only those find shows up after the merge, so it is fixed forward before
any release. A release tag's pipeline runs only `release`, which creates its
GitLab release: its commit was tested on `main`, and GitHub builds the image.
Other tags, e.g. mox's, get no pipeline.

GitLab's `checks` job adds, blocking, on Go 1.27: `go vet` (also for
linux/386), `ineffassign` v0.1.0, `staticcheck` v0.8.2 without SA1019 (see "Decisions"), `govulncheck` v1.10.0, and `actionlint` v1.7.12 with Debian's
`shellcheck` on `.github/workflows/muxx-image.yml` (not on
`build-test.yml`). Those versions are pinned there and bumped by hand; run them
locally at the same versions with `go run ...@<pin>`.
Pipelines take their definition from `main` (see "Settings outside git"). A
branch that changes `.gitlab-ci.yml` is tested with its own version instead:
the `ci-changes` job runs it as a child pipeline and `checks` skips itself, so
it runs once (secret detection runs in both; `race` and SAST do not
run on branches at all). The parent runs `main`'s file, so jobs a change
removes from branches still show there until it is merged.

GitLab's `race` job runs `make test-race`, the whole suite under the race
detector, on Go 1.27, on `main` only; locally, `go test -race` on the touched
packages before pushing is what catches a race before the merge. On a
failure its job log shows each package's result and each failure in context,
with the package's shuffle seed (repeat the order with `go test -race
-shuffle=<seed>`), and the last lines of the output, for a failure outside
the tests; the whole output is the job's `race.log` artifact. A
failing package prints its whole log, which on 2026-12-17 passed GitLab's
4 MB job log limit and hid the failure. Do not run
other gates while a test run with `TMPDIR=$PWD/tmp` is going: `./...` then
includes its temporary package copies in `tmp/` and fails with errors that are
not real.

## Decisions

- 2026-12-13: muxx is a fork. The last merge from mox was `b32f0de`
  (2026-10-27). Findings in code that came from mox are muxx's to fix now;
  until they are, staticcheck's SA1019 deprecations in `http/` stay excluded
  in CI.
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
    as a single part, and counted in `mox_store_parse_limit_hit_total`.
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
    added 120,000 metric series.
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
  through (`href=" javascript:"`, `srcdoc`), which the sandbox and CSP of
  every message view block; no limit on all connections together or on a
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
    could not be opened at all.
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
    got gzip: the code indexed the wrong list.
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
    way. `WriteDynamicLocked` also reads back what it would write.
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
