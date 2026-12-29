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
this renaming, is planned later (see "Decisions").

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
It sets `MUXX_BROWSERTEST=required`: the browser tests (`TestBrowser` in
`webmail`, `webaccount` and `webadmin`, scripts in `browser_test.js`) are
skipped where no Chrome or Chromium is found, except then. `CHROME` names
another binary. GitLab does not repeat it: its `gates` job did, on `main`,
until 2026-11-21, and was dropped as a duplicate; add it back if GitLab is ever
used without GitHub.

To save GitLab compute minutes, which are counted per job: branches run only
`checks` and secret detection; `main` also runs `race` and SAST after the
merge. A
problem only those find shows up after the merge, so it is fixed forward before
any release. A release tag's pipeline runs only `release`, which creates its
GitLab release: its commit was tested on `main`, and GitHub builds the image.
Other tags, e.g. mox's, get no pipeline.

GitLab's `checks` job adds, blocking, on Go 1.27: `go vet` (also for
linux/386), `ineffassign` v0.1.0, `staticcheck` v0.8.2 with all its checks
(`-checks all`, so also the form of comments), `govulncheck` v1.10.0,
and `actionlint` v1.7.12 on all workflows, with Debian's `shellcheck`, which
also checks the scripts. Those versions are pinned there and bumped by hand; run
them locally at the same versions with `go run ...@<pin>`.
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
4 MB job log limit and hid the failure. Not in CI, by hand before a release that
touches delivery or stored types: `make test-integration` (Docker; it sends the
whole directory as build context, so use a clean clone) and `test-upgrade.sh`
(data of every mox release still opens). Do not run
other gates while a test run with `TMPDIR=$PWD/tmp` is going: `./...` then
includes its temporary package copies in `tmp/` and fails with errors that are
not real.

## Decisions

The decision log, with the reasons, is [DECISIONS.md](DECISIONS.md). Read it
before changing limits, logins, sessions, delivery or the reports, and before
reporting something as a finding: much was measured and left as is on purpose.
Add new decisions there, also decisions not to change something.

- muxx is a fork since 2026-12-13: mox's code is muxx's to fix, and reviews
  cover all code on the paths they touch, whoever wrote it.
- Authentication decisions are closed; see "Authentication decisions" there.
