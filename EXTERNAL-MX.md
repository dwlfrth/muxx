# External MX domains

A domain with `ExternalMX: true` in `domains.conf` gets its incoming email at
other mail servers: its MX records do not point to this server. This server
only sends email for it. The reference for the setting is its description in
`config/doc.go`; this page explains how to use it.

Typical uses:

- **Your own address, forwarded elsewhere.** Email to `you@example.com` goes
  through forwarding at your DNS provider to an address this server receives,
  and you send as `you@example.com` through this server.
- **A domain shared with other providers.** Some people at the domain use this
  server to send, others use another email provider for everything.
- **Transactional email** from apps, with no incoming email at all.

Everything below works the same with or without a relay or smarthost.

## What changes for the domain

- **Incoming email is refused.** SMTP deliveries to any address at the domain
  get `550 5.1.1 not accepting email for domain`, even for addresses configured
  for an account or alias.
- **Email to the domain goes to its MX hosts.** When an account here sends to
  an address at the domain, including to colleagues who have no account here,
  the message is queued and delivered to the domain's MX hosts, as for any
  other remote domain.
- **Addresses at the domain still work for sending and logging in.** Add them
  to accounts as usual. Messages are DKIM-signed with the domain's keys.

## Shared addresses: aliases

An alias at an external MX domain shares an address, such as
`support@example.com`, for sending. Each member account can send with it as
the From address. Aliases there always have `AllowMsgFrom`: it is turned on
for new aliases, and the configuration is refused without it. Email to the
alias address goes to the domain's MX hosts like all other email for the
domain, so the external mail server must deliver it to the right people.

```
Domains:
	example.com:
		ExternalMX: true
		Aliases:
			support:
				Addresses:
					- alice@example.org
					- bob@example.org
				AllowMsgFrom: true
```

A catchall address (`@example.com`) is not possible: it would allow its
account to send as every address at the domain, including those of people
who use other email providers, with the domain's DKIM signature.

An address at an external MX domain can be a member of an alias at a domain
that does receive email here. Email to that alias is then delivered to the
member's account on this server, with the address's `Mailbox` and `Rulesets`.
Someone must read that account.

## Ways to send

All of them check that the account may use the From address: its own
addresses, and aliases with `AllowMsgFrom` it is a member of.

| | Webmail | SMTP submission | Web API | `mox sendmail` |
|---|---|---|---|---|
| Connection | HTTPS | Port 465 with TLS (submissions), or 587 with STARTTLS | HTTPS | SMTP submission to a configured server |
| From address | Chosen in the compose window | Set by the client | Set in the request; default is the login address | The configured `From` |
| SMTP MAIL FROM (envelope sender) | The From address | **Set by the client**, checked separately; can differ from From | The From address | The configured `From` |
| Copy in Sent mailbox | Yes, if the account has a Sent mailbox | No: the client saves its own copy | Only with `SaveSent` | No |

Notes:

- **Webmail From address.** A new message starts with the address you logged
  in with. A reply starts with your address from the original message's `To`
  header only when it is the only address there; otherwise it also starts with
  your login address. Log in with the address you send from most, and check
  From before sending.
- **Apps and devices** should each get their own account, with only the
  addresses they need: its password also gives access to the account's email.
- **`mox sendmail`** reads `/etc/moxsubmit.conf`. For port 465, set
  `TLS: true`. It sends each message to one recipient: the one given, or with
  `-t` the `To` header. If submitting fails, the message is saved in the directory
  `moxsubmit.failures` in the user's home directory.

## Sending through another provider

Outgoing email can be delivered through another provider's submission
server: configure a transport in `mox.conf` and a route in `domains.conf`,
globally, for the domain or for an account.

- **Routes match the envelope sender (SMTP MAIL FROM), not the From
  header.** For webmail and the web API they are the same. With SMTP
  submission, the client chooses the envelope sender, so it decides the route.
- **Account routes are checked first, then domain routes, then global
  routes.** Set `FromDomain` on an account route, or it applies to all email of
  that account. Routes cannot match single addresses.
- **SPF.** The domain's SPF record must allow the servers that actually
  deliver the email: this server, the provider, or both.
- **DMARC** passes when either SPF passes for the envelope sender's domain,
  or a DKIM signature verifies, for a domain that matches the From domain. By
  default (relaxed matching) every domain under the same registered domain
  matches: for From `example.com`, also `bounce.example.com`, and for From
  `mail.example.com`, also `example.com`. With `adkim=s` or `aspf=s` in the
  DMARC record, only the exact From domain matches. A provider that
  changes the message can break this server's DKIM signature; then DMARC
  depends on the provider signing for the domain.

## Bounces and failures

| What failed | Where the notice goes |
|---|---|
| This server could not deliver | To the sending account on this server, also when sending as a shared alias address. Someone must read it. |
| Another server bounces it later | To the envelope sender, so to the domain's MX hosts. The external mail server must accept that address. |

- With `FromIDLoginAddresses`, the envelope sender gets a unique ID, as in
  `you+id@example.com`. The external mail server must accept those addresses.
  This server can only match a later bounce to the message when the ID is
  still in the recipient address when the bounce arrives here. Forwarding to
  a plain address loses it. Do not rely on outgoing webhooks or the
  suppression list for those bounces.
- With SMTP submission, a client can use an envelope sender at a domain that
  receives email here, so later bounces come back to this server. Routes and
  SPF then follow that domain, and DMARC depends on the DKIM signature.

## FromIDLoginAddresses: known crash

`FromIDLoginAddresses` needs a `LocalpartCatchallSeparator` on the domain of
the login address, but the unique ID is added with the separator of the From
address's domain. When that domain has no separator, sending fails and the
message is not queued: SMTP drops the connection, webmail and the web API
return an error. This is a bug in mox. Until it is
fixed, give every domain used as From address by these accounts a separator,
and with SMTP submission use the same separator for the envelope sender's
domain and the From domain.

## Email this server sends by itself

- **DMARC reports** are sent from `postmaster@` the server's host name, which
  cannot be an external MX domain.
- **TLS reports** are sent from `postmaster@` the host name's domain if it
  signs with DKIM. If the host name is not a configured domain, the closest
  configured parent domain is used, and that can be an external MX domain:
  replies and bounces then go to its MX hosts.
- **Delivery failure notices for incoming email** are sent from `postmaster@`
  the recipient's domain, which receives email here: recipients at external MX
  domains are refused before the message is accepted.

## From SendOnly

This setting was named `SendOnly` up to release
[muxx-202611260055](https://github.com/dwlfrth/muxx/releases/tag/muxx-202611260055).
Newer releases refuse a `domains.conf` with `SendOnly`, and older releases one
with `ExternalMX`: rename the setting together with the upgrade or rollback.
