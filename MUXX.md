# muxx

muxx is a mail server forked from [mox](https://github.com/mjl-/mox), the
modern full-featured mail server by Mechiel Lukkien. This file describes what
muxx adds and changes, and how its versions and images work; installation,
configuration and the FAQ are in [README.md](README.md).

## Features

Each feature is off unless configured. The release linked is the first that
has the feature, and its release note has the details.

| Feature | Setting | Release |
|---|---|---|
| External MX domains: a domain whose email is received elsewhere, and only sent through this server, see [EXTERNAL-MX.md](EXTERNAL-MX.md) | `ExternalMX` in a domain in `domains.conf`, named `SendOnly` up to muxx-202611260055 | [muxx-202611210226](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611210226) |
| Leave the server's own private IP address out of the Received header | `HidePrivateReceivedIP` in `muxx.conf` | [muxx-202611211643](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611211643) |
| Spam filtering and training with rspamd, see [rspamd/README.md](rspamd/README.md) | `Rspamd` section in `muxx.conf` | [muxx-202611232229](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611232229) |
| rspamd checks without password, so rspamd's greylisting, rate limits, neural network and reputation apply | `CheckURL` in the `Rspamd` section | [muxx-202611260055](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611260055) |
| Shared addresses at external MX domains: aliases whose members send with the alias address | `Aliases` with `AllowMsgFrom` at an `ExternalMX` domain | [muxx-202612040237](https://github.com/dwlfrth/muxx/releases/tag/muxx-202612040237) |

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
greeting, the IMAP ID, the HTTP User-Agent, the command line, help texts and
log messages, the titles of the web interfaces, its own message and webhook
headers (`X-Muxx-*`), its metrics (`muxx_*`), the default configuration file
(`muxx.conf`), the service files it generates (`muxx.service`,
`muxx.freebsd.rc`), the environment variables `MUXXCONF` and `MUXX_DOCKER`,
and the default system user and home directory (`muxx`, `/home/muxx`).

Internally it is still mox: the Go module, `domains.conf`, internal
environment variables and links to mox keep their names.

## Versions

Releases are annotated git tags `muxx-YYYYMMDDHHMM`, in UTC, e.g.
`muxx-202611191730`. The tag message is the release note: what the release
changes. Each release also
has a page on the Releases of GitHub and GitLab, made from that note.

A release build shows its release and the version stamp Go gives the commit,
e.g. `muxx 202611191730 (v0.0.18-0.20261119…-ac22e02)`; the stamp counts from
mox's last release tag, `v0.0.17`. Up to the fork, versions read
`(mox v0.0.18-…)`.

## Building

As mox, see [README.md](README.md). A release build is made from a commit
with a muxx tag, and carries that tag:

    tag=$(git describe --tags --exact-match --match 'muxx-*') &&
      go build -o muxx -ldflags "-X github.com/mjl-/mox/moxvar.Distribution=$tag"

On a commit without a muxx tag, `git describe` fails and nothing is built. A
binary built with a name other than a lower case name of letters and digits,
optionally followed by a dash and a release, refuses to start.

Any other build is a development build, marked as such instead of as a
release, e.g. `muxx dev (v0.0.18-…-531ebb8…)`:

    go build -o muxx

## Image

Each release is published as a container image for linux/amd64, named after the
release, e.g. `ghcr.io/dwlfrth/muxx:202611191730`. There is no `latest`: choose
a release. The image runs `muxx serve` in `/muxx`, so it expects its
configuration in `/muxx/config` and, with the default configuration, its data
in `/muxx/data`.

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
muxx changes nothing in upstream's code for it.
