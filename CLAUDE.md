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
