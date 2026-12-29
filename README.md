muxx is a modern full-featured open source secure mail server for
low-maintenance self-hosted email. It is a fork of
[mox](https://github.com/mjl-/mox), by Mechiel Lukkien.

What muxx adds to mox, how its versions and images work, and how it relates
to mox are in [MUXX.md](MUXX.md). See Quickstart below to get started.

## Features

- Quick and easy to start/maintain mail server, for your own domain(s).
- SMTP (with extensions) for receiving, submitting and delivering email.
- IMAP4 (with extensions) for giving email clients access to email.
- Webmail for reading/sending email from the browser.
- SPF/DKIM/DMARC for authenticating messages/delivery, also DMARC aggregate
  reports.
- Reputation tracking, learning (per user) host-, domain- and
  sender address-based reputation from (Non-)Junk email classification.
- Bayesian spam filtering that learns (per user) from (Non-)Junk email, or
  spam filtering with rspamd, see [rspamd/README.md](rspamd/README.md).
- Slowing down senders with no/low reputation or questionable email content
  (similar to greylisting). Rejected emails are stored in a mailbox called Rejects
  for a short period, helping with misclassified legitimate synchronous
  signup/login/transactional emails.
- Internationalized email (EIA), with unicode in email address usernames
  ("localparts"), and in domain names (IDNA).
- Automatic TLS with ACME, for use with Let's Encrypt and other CA's.
- DANE and MTA-STS for inbound and outbound delivery over SMTP with STARTTLS,
  including REQUIRETLS and with incoming/outgoing TLSRPT reporting.
- Web admin interface that helps you set up your domains, accounts and list
  aliases (instructions to create DNS records, configure
  SPF/DKIM/DMARC/TLSRPT/MTA-STS), for status information, and modifying the
  configuration file.
- Account autodiscovery (with SRV records, Microsoft-style, Thunderbird-style,
  and Apple device management profiles) for easy account setup (though client
  support is limited).
- Webserver with serving static files and forwarding requests (reverse
  proxy), so port 443 can also be used to serve websites.
- Simple HTTP/JSON API for sending transaction email and receiving delivery
  events and incoming messages (webapi and webhooks).
- Prometheus metrics and structured logging for operational insight.
- "muxx localserve" subcommand for running muxx locally for email-related
  testing/developing, including pedantic mode.

muxx's own features, each with the release that added it, are listed in
[MUXX.md](MUXX.md#features).

muxx is available under the MIT license, like mox, which was created by
Mechiel Lukkien. It includes BSD-3-claused code from the Go Authors, and the
Public Suffix List by Mozilla under Mozilla Public License, v2.0. See
[MUXX.md](MUXX.md#license).

muxx has automated tests, including for interoperability with Postfix for SMTP.
The code is heavily cross-referenced with the RFCs for readability/maintainability.

# Quickstart

The easiest way to get started with serving email for your domain is to get a
(virtual) machine dedicated to serving email, name it `[host].[domain]` (e.g.
mail.example.com). Having a DNSSEC-verifying resolver installed, such as
unbound, is highly recommended. Run as root:

	# Create muxx user and homedir (or pick another name or homedir):
	useradd -m -d /home/muxx muxx

	cd /home/muxx
	... compile muxx or copy it from the image to this directory, see below ...

	# Generate config files for your address/domain:
	./muxx quickstart you@example.com

The quickstart:

- Creates configuration files muxx.conf and domains.conf.
- Adds the domain and an account for the email address to domains.conf
- Generates an admin and account password.
- Prints the DNS records you need to add, for the machine and domain.
- Prints commands to start muxx, and optionally install muxx as a service.

A machine that doesn't already run a webserver is highly recommended because
modern email requires HTTPS, and muxx currently needs to run a webserver for
automatic TLS with ACME.  You could combine muxx with an existing webserver, but
it requires a lot more configuration. If you want to serve websites on the same
machine, consider using the webserver built into muxx. If you want to run an
existing webserver on port 443/80, see `muxx help quickstart`.

After starting, you can access the admin web interface on internal IPs.

# Compiling

Each release comes prebuilt for linux/amd64 and linux/arm64 in its container
image, see Docker below. To run that binary without docker, copy it out of the image:

	docker create --name muxx-bin ghcr.io/dwlfrth/muxx:<release>
	docker cp muxx-bin:/bin/muxx ./muxx && docker rm muxx-bin

For other platforms, or to build it yourself, compile it. You need a recent Go toolchain, at least the version in go.mod, see
https://go.dev/doc/manage-install. To compile a release to binary "muxx", with
the release tag from https://github.com/dwlfrth/muxx/releases:

	git clone https://github.com/dwlfrth/muxx.git && cd muxx
	git checkout <release tag>
	tag=$(git describe --tags --exact-match --match 'muxx-*') &&
	  CGO_ENABLED=0 go build -o muxx -ldflags "-X github.com/dwlfrth/muxx/moxvar.Distribution=$tag"

A build without the `-ldflags` setting is a development build; see
[MUXX.md](MUXX.md#building).

muxx only compiles for and fully works on unix systems. It also compiles for
Windows, but "muxx serve" does not work there, though "muxx localserve" (for a
local test instance) and most other subcommands do. It does not compile for
Plan 9.

# Docker

You can also run muxx with the container image `ghcr.io/dwlfrth/muxx`, with a
tag for each release, `ghcr.io/dwlfrth/muxx:<release>`, see
https://github.com/dwlfrth/muxx/releases, and `latest`, the newest release. For
a server, pin a release: some need an action before the upgrade. See [docker-compose.yml](docker-compose.yml) to get started, and
[MUXX.md](MUXX.md#image) for what the image contains.

It is important to run with docker host networking, so muxx can use the public
IPs and has correct remote IP information for incoming connections (important
for junk filtering and rate-limiting).

# Development

See develop.txt for instructions/tips for developing on muxx.

# FAQ - Frequently Asked Questions

## Why muxx?

mox aims to make running a mail server easy and nearly effortless, with a
single program instead of half a dozen services. muxx keeps that, and goes its
own way where its users need more, for example in spam filtering and
authentication. What it adds is in [MUXX.md](MUXX.md#features).

## Where is the documentation?

Documentation is integrated into, and generated from the code.

Run "muxx" without arguments to list its subcommands and usage, and "muxx help
[subcommand]" for more details. The same help output, for all commands, is in
[doc.go](doc.go).

muxx is configured through configuration files, and each field comes with
documentation. The example config files, with all fields and their
documentation, are printed by "muxx config describe-static" and "muxx config
describe-domains", and are in [config/doc.go](config/doc.go).

If you're missing some documentation, please create an issue describing what is
unclear or confusing.

## Is muxx affected by SMTP smuggling?

muxx itself is not affected: it only treats "\r\n.\r\n" as SMTP end-of-message.
But read on for caveats.

SMTP smuggling exploits differences in handling by SMTP servers of: carriage
returns (CR, or "\r"), newlines (line feeds, LF, "\n") in the context of "dot
stuffing".  SMTP is a text-based protocol. An SMTP transaction to send a
message is finalized with a "\r\n.\r\n" sequence. This sequence could occur in
the message being transferred, so any verbatim "." at the start of a line in a
message is "escaped" with another dot ("dot stuffing"), to not trigger the SMTP
end-of-message. SMTP smuggling takes advantage of bugs in some mail servers
that interpret other sequences than "\r\n.\r\n" as SMTP end-of-message. For
example "\n.\n" or even "\r.\r", and perhaps even other magic character
combinations.

SMTP transactions with bare carriage returns are rejected. Sending messages
with bare carriage returns to buggy mail servers can cause those mail servers
to materialize non-existent messages. Because muxx rejects messages with bare
carriage returns, sending a message through muxx cannot be used to trigger
those bugs.

muxx can still handle bare carriage returns in email messages, e.g. those
imported from mbox files or Maildirs, or from messages added over IMAP. It
still fixes up messages with bare newlines by adding the missing carriage
returns.

An SMTP transaction for a message containing "\n.\n" or "\r\n.\n" is rejected
with a message mentioning SMTP smuggling.

## How do I import/export email?

Use the import functionality on the accounts web page to import a zip/tgz with
maildirs/mbox files, or use the "muxx import maildir" or "muxx import mbox"
subcommands. You could also use your IMAP email client, add your muxx account,
and copy or move messages from one account to the other.

Similarly, see the export functionality on the accounts web page and the "muxx
export maildir" and "muxx export mbox" subcommands to export email. Labels are
exported too. The few that cannot be, e.g. more than 21 per mailbox in a maildir,
are listed in "errors.txt" in the export, or only in the log when downloading a
single mbox file.

Importing large mailboxes may require a lot of memory (a limitation of the
current database). Splitting up mailboxes in smaller parts (e.g. 100k messages)
would help.

## Where do I report a bug?

File an issue at https://github.com/dwlfrth/muxx/issues/new. Report a security
issue privately instead, see "How secure is muxx?".

## How do I change my password?

Regular users can change their password at the account page, e.g.
`http://localhost/`. Or you can set a password with "muxx setaccountpassword".

Changing the password removes all of the account's app passwords: devices that
used one need a new one, made on the account page. With two-factor
authentication on, or single sign-on for the account's domain, mail clients
(IMAP, SMTP) and the web API cannot use the account password at all, only app
passwords. See [MUXX.md](MUXX.md#features).

The admin can change the password of any account through the admin page, at
`http://localhost/admin/` by default: log in with an account that has admin
rights, or with the admin password and an empty username (unless
`NoAdminPassword` is set in muxx.conf).

The account and admin pages are served on localhost for configs created with
the quickstart.  To access these from your browser, run
`ssh -L 8080:localhost:80 you@yourmachine` locally and open
`http://localhost:8080/[...]`.

The admin password can be changed with "muxx setadminpassword".

## How do I configure a second muxx instance as a backup MX?

muxx does not provide an option for that. It does spam filtering based on
reputation of received messages. It would take a good amount of work to share
that information with a backup MX. Without that information, spammers could
use a backup MX to get their spam accepted.

You can simply run a single SMTP server. Machines and network connectivity are
stable nowadays, and email delivery will be retried for many hours during
temporary errors (e.g. when rebooting a machine after updates).

## How do I stay up to date?

muxx has no built-in update check: the one in mox announced only mox releases,
which do not apply to muxx. Watch muxx's releases instead, with the github
"watch" feature or the RSS feed for releases
(https://github.com/dwlfrth/muxx/releases.atom).

Keep in mind you have a responsibility to keep the internet-connected software
you run up to date and secure.

## How do I upgrade my muxx installation?

You can typically just put a new binary in place and restart. If manual
actions are required, the release notes mention them. Check the release notes
of all releases between your current installation and the release you're
upgrading to.

Before upgrading, make a backup of the config & data directory with `muxx backup
<destdir>`. This copies all files from the config directory to
`<destdir>/config`, and creates `<destdir>/data` with a consistent snapshots of
the database files, and message files from the outgoing queue and accounts.
Using the new muxx binary, run `muxx verifydata <destdir>/data` (do NOT use the
"live" data directory!) for a dry run. If this fails, an upgrade will probably
fail too.

Important: verifydata with the new muxx binary can modify the database files
(due to automatic schema upgrades). So make a fresh backup again before the
actual upgrade. See the help output of the "backup" and "verifydata" commands
for more details.

During backup, message files are hardlinked if possible, and copied otherwise.
Using a destination directory like `data/tmp/backup` increases the odds
hardlinking succeeds: the default systemd service file mounts the data
directory separately, so hardlinks to outside the data directory are
cross-device and will fail.

If an upgrade fails and you have to restore (parts) of the data directory, you
should run `muxx verifydata <datadir>` (with the original binary) on the
restored directory before starting muxx again. If problematic files are found,
for example queue or account message files that are not in the database, run
`muxx verifydata -fix <datadir>` to move away those files. After a restore, you may
also want to run `muxx bumpuidvalidity <account>` for each account for which
messages in a mailbox changed, to force IMAP clients to synchronize mailbox
state.

## How do I move from mox to muxx?

As for an upgrade, above: make a backup and run `muxx verifydata` on it first.
muxx reads its configuration from `config/muxx.conf` by default, or from
`$MUXXCONF`: rename `config/mox.conf`, or start muxx with `-config
config/mox.conf`. A mox installation newer than the mox version muxx forked
from (see [MUXX.md](MUXX.md#relation-to-mox)) may have data muxx does not
know.

## How secure is muxx?

Security is high on the priority list. Don't expect no bugs at all. muxx has
automated tests for some security aspects, e.g. for login, and uses fuzzing.
It is written in Go, so some classes of bugs such as buffer mishandling do not
typically result in privilege escalation.  Of course logic bugs will still
exist. If you find a security issue, report it privately at
https://github.com/dwlfrth/muxx/security/advisories/new, not as a public issue.

## I'm now running an email server, but how does email work?

Congrats and welcome to the club! Running an email server on the internet comes
with some responsibilities so you should understand how it works. See
https://explained-from-first-principles.com/email/ for a thorough explanation.

## What are the minimum requirements to run muxx?

muxx does not need much. Nowadays most machines are larger than it needs. You
can start with a machine with 512MB RAM, any CPU will do. For storage you
should account for the size of the email messages (no compression currently),
an additional 15% overhead for the meta data, and add some more headroom.
Expand as necessary.

## Won't the big email providers block my email?

It is a common misconception that it is impossible to run your own email server
nowadays. The claim is that the handful big email providers will simply block
your email. However, you can run your own email server just fine, and your
email will be accepted, provided you are doing it right.

If your email is rejected, it is often because your IP address has a bad email
sending reputation. Email servers often use IP blocklists to reject email
networks with a bad email sending reputation. These blocklists often work at
the level of whole network ranges. So if you try to run an email server from a
hosting provider with a bad reputation (which happens if they don't monitor
their network or don't act on abuse/spam reports), your IP too will have a bad
reputation and other mail servers (both large and small) may reject messages
coming from you. During the quickstart, muxx checks if your IPs are on a few
often-used blocklists. It's typically not a good idea to host an email server
on the cheapest or largest cloud providers: They often don't spend the
resources necessary for a good reputation, or they simply block all outgoing
SMTP traffic. It's better to look for a technically-focused local provider.
They too may initially block outgoing SMTP connections on new machines to
prevent spam from their networks. But they will either automatically open up
outgoing SMTP traffic after a cool down period (e.g. 24 hours), or after you've
contacted their support.

After you get past the IP blocklist checks, email servers use many more signals
to determine if your email message could be spam and should be rejected. muxx
helps you set up a system that doesn't trigger most of the technical signals
(e.g. with SPF/DKIM/DMARC). But there are more signals, for example: Sending to
a mail server or address for the first time. Sending from a newly registered
domain (especially if you're sending automated messages, and if you send more
messages after previous messages were rejected), domains that existed for a few
weeks to a month are treated more friendly. Sending messages with content that
resembles known spam messages.

Should your email be rejected, you will typically get an error message during
the SMTP transaction that explains why. In the case of big email providers the
error message often has instructions on how to prove to them you are a
legitimate sender.

## Can muxx deliver through a smarthost?

Yes, you can configure a "Transport" in muxx.conf and configure "Routes" in
domains.conf to send some or all messages through the transport. A transport
can be an SMTP relay or authenticated submission, or making muxx make outgoing
connections through a SOCKS proxy.

For an example, and details about Transports and Routes, see the "Transports"
field and the example transport in [config/doc.go](config/doc.go), and the
"Routes" field of domains.conf there.

Remember to add the IP addresses of the transport to the SPF records of your
domains. Keep in mind some 3rd party submission servers may mishandle your
messages, for example by replacing your Message-Id header and thereby
invalidating your DKIM-signatures, or rejecting messages with more than one
DKIM-signature.

## Can I use muxx to send transactional email?

Yes. While you can use SMTP submission to send messages you've composed
yourself, and monitor a mailbox for DSNs, a more convenient option is to use
the HTTP/JSON-based webapi and webhooks.

The webapi can be used to send outgoing messages that muxx composes. The web
api can also be used to deal with messages stored in an account, like changing
message flags, retrieving messages in parsed form or individual parts of
multipart messages, or moving messages to another mailbox or deleting messages
altogether.

Webhooks can be used to receive updates about incoming and outgoing
deliveries. muxx can automatically manage per account suppression lists.

See [webapi/doc.go](webapi/doc.go) and [webhook/webhook.go](webhook/webhook.go)
for details.

## Can I use existing TLS certificates/keys?

Yes. The quickstart command creates a config that uses ACME with Let's Encrypt,
but you can change the config file to use existing certificate and key files.

You'll see "ACME: letsencrypt" in the "TLS" section of the "public" Listener.
Remove or comment out the ACME-line, and add a "KeyCerts" section, see the
"KeyCerts" field in [config/doc.go](config/doc.go).

You can have multiple certificates and keys: The line with the "-" (dash) is
the start of a list item. Duplicate that line up to and including the line with
KeyFile for each certificate/key you have. muxx makes a TLS config that holds
all specified certificates/keys, and uses it for all services for that Listener
(including a webserver), choosing the correct certificate for incoming
requests.

Keep in mind that for each email domain you host, you will need a certificate
for `mta-sts.<domain>`, `autoconfig.<domain>` and `mail.<domain>`, unless you
disable MTA-STS, autoconfig and the client-settings-domain for that domain.

muxx opens the key and certificate files during initial startup, as root (and
passes file descriptors to the unprivileged process).  No special permissions
are needed on the key and certificate files.

## Can I directly access mailboxes through the file system?

No, muxx only provides access to email through protocols like IMAP.

While it can be convenient for users/email clients to access email through
conventions like Maildir, providing such access puts quite a burden on the
server: The server has to continuously watch for changes made to the mail store
by external programs, and sync its internal state. By only providing access to
emails through muxx, the storage/state management is simpler and easier to
implement reliably.

Not providing direct file system access also allows future improvements in the
storage mechanism. Such as encryption of all stored messages. Programs won't be
able to access such messages directly.

muxx stores metadata about delivered messages in its per-account message index
database, more than fits in a simple (filename-based) format like Maildir. The
IP address of the remote SMTP server during delivery, SPF/DKIM/DMARC domains
and validation status, and more...

For efficiency, muxx doesn't prepend message headers generated during delivery
(e.g. Authentication-Results) to the on-disk message file, but only stores it
in the database. This prevents a rewrite of the entire message file. When
reading a message, muxx combines the prepended headers from the database with
the message file.

muxx user accounts have no relation to operating system user accounts. Multiple
system users reading their email on a single machine is not very common
anymore. All data (for all accounts) stored by muxx is accessible only by the
muxx process.  Messages are currently stored as individual files in standard
Internet Message Format (IMF), at `data/accounts/<account>/msg/<dir>/<msgid>`:
`msgid` is a consecutive unique integer id assigned by the per-account message
index database; `dir` groups 8k consecutive message ids into a directory,
ensuring they don't become too large.  The message index database file for an
account is at `data/accounts/<account>/index.db`, accessed with the bstore
database library, which uses bbolt (formerly BoltDB) for storage, a
transactional key/value library/file format inspired by LMDB.

## How do I block IPs with authentication failures with fail2ban?

muxx includes a rate limiter for IPs/networks that cause too many authentication
failures. It automatically unblocks such IPs/networks after a while. So you may
not need fail2ban. If you want to use fail2ban, you could use this snippet:

	[Definition]
	failregex = .*failed authentication attempt.*remote=<HOST>
	ignoreregex =
