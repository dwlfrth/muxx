package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mjl-/sconf"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/sasl"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/smtpclient"
)

var submitconf struct {
	LocalHostname                   string           `sconf-doc:"Hosts don't always have an FQDN, set it explicitly, for EHLO."`
	Host                            string           `sconf-doc:"Host to dial for delivery, e.g. mail.<domain>."`
	Port                            int              `sconf-doc:"Port to dial for delivery, e.g. 465 for submissions, 587 for submission, or perhaps 25 for smtp."`
	TLS                             bool             `sconf-doc:"Connect with TLS. Usually for connections to port 465."`
	STARTTLS                        bool             `sconf-doc:"After starting in plain text, use STARTTLS to enable TLS. For port 587 and 25."`
	TLSInsecureSkipVerify           bool             `sconf:"optional" sconf-doc:"If true, do not verify the server TLS identity."`
	Username                        string           `sconf-doc:"For SMTP authentication."`
	Password                        string           `sconf:"optional" sconf-doc:"For password-based SMTP authentication, e.g. SCRAM-SHA-256-PLUS, CRAM-MD5, PLAIN, LOGIN."`
	ClientAuthEd25519PrivateKey     string           `sconf:"optional" sconf-doc:"If set, used for TLS client authentication with a certificate. The private key must be a raw-url-base64-encoded ed25519 key. A basic certificate is composed automatically. The server must use the public key of a certificate to identify/verify users."`
	ClientAuthCertPrivateKeyPEMFile string           `sconf:"optional" sconf-doc:"If set, an absolute path to a PEM file containing both a PKCS#8 unencrypted private key and a certificate. Used for TLS client authentication."`
	AuthMethod                      string           `sconf:"optional" sconf-doc:"If set, only attempt this authentication mechanism. E.g. EXTERNAL (for TLS client authentication), SCRAM-SHA-256-PLUS, SCRAM-SHA-256, SCRAM-SHA-1-PLUS, SCRAM-SHA-1, CRAM-MD5, PLAIN, LOGIN. If not set, any mutually supported algorithm can be used, in order listed, from most to least secure. It is recommended to specify the strongest authentication mechanism known to be implemented by the server, to prevent mechanism downgrade attacks. Exactly one of Password, ClientAuthEd25519PrivateKey and ClientAuthCertPrivateKeyPEMFile must be set."`
	From                            string           `sconf-doc:"Address for MAIL FROM in SMTP and From-header in message."`
	DefaultDestination              string           `sconf:"optional" sconf-doc:"Used when specified address does not contain an @ and may be a local user (eg root)."`
	RequireTLS                      RequireTLSOption `sconf:"optional" sconf-doc:"If yes, submission server must implement SMTP REQUIRETLS extension, and connection to submission server must use verified TLS. If no, a TLS-Required header with value no is added to the message, allowing fallback to unverified TLS or plain text delivery despite recipient domain policies. By default, the submission server will follow the policies of the recipient domain (MTA-STS and/or DANE), and apply unverified opportunistic TLS with STARTTLS."`

	// For TLS client authentication with a certificate. Either from
	// ClientAuthEd25519PrivateKey or ClientAuthCertPrivateKeyPEMFile.
	clientCert *tls.Certificate
}

type RequireTLSOption string

const (
	RequireTLSDefault RequireTLSOption = ""
	RequireTLSYes     RequireTLSOption = "yes"
	RequireTLSNo      RequireTLSOption = "no"
)

func cmdConfigDescribeSendmail(c *cmd) {
	c.params = ">/etc/moxsubmit.conf"
	c.help = `Describe configuration for muxx when invoked as sendmail.`
	if len(c.Parse()) != 0 {
		c.Usage()
	}

	err := sconf.Describe(os.Stdout, submitconf)
	xcheckf(err, "describe config")
}

func cmdSendmail(c *cmd) {
	c.params = "[-Fname] [ignoredflags] [-t] [< messagefile]"
	c.help = `Sendmail is a drop-in replacement for /usr/sbin/sendmail to deliver emails sent by unix processes like cron.

If invoked as "sendmail", it will act as sendmail for sending messages. Its
intention is to let processes like cron send emails. Messages are submitted to
an actual mail server over SMTP. The destination mail server and credentials are
configured in /etc/moxsubmit.conf, see muxx config describe-sendmail. The From
message header is rewritten to the configured address. When the addressee
appears to be a local user, because without @, the message is sent to the
configured default address.

If submitting an email fails, it is added to a directory moxsubmit.failures in
the user's home directory.

Most flags are ignored to fake compatibility with other sendmail
implementations. A single recipient or the -t flag with a To-header is required.
A Bcc header is removed. With the -t flag, addresses in Cc and Bcc headers do
not receive the email.

/etc/moxsubmit.conf should be group-readable and not readable by others and this
binary should be setgid that group:

	groupadd moxsubmit
	install -m 2755 -o root -g moxsubmit muxx /usr/sbin/sendmail
	touch /etc/moxsubmit.conf
	chown root:moxsubmit /etc/moxsubmit.conf
	chmod 640 /etc/moxsubmit.conf
	# edit /etc/moxsubmit.conf
`

	// We are faking that we parse flags, this is non-standard, we want to be lax and ignore most flags.
	args := c.flagArgs
	c.flagArgs = []string{}
	c.Parse() // We still have to call Parse for the usage gathering.

	// Typical cron usage of sendmail:
	// anacron: https://salsa.debian.org/debian/anacron/-/blob/c939c8c80fc9419c11a5e6be5cbe84f03ad332fd/runjob.c#L183
	// cron: https://github.com/vixie/cron/blob/fea7a6c5421f88f034be8eef66a84d8b65b5fbe0/config.h#L41

	tflag, args := sendmailFlags(args)

	// todo: perhaps allow configuration of config file through environment variable? have to keep in mind that mox with setgid moxsubmit would be reading the file.
	const confPath = "/etc/moxsubmit.conf"
	err := sconf.ParseFile(confPath, &submitconf)
	xcheckf(err, "parsing config")

	var nsecrets int
	for _, s := range []string{submitconf.Password, submitconf.ClientAuthEd25519PrivateKey, submitconf.ClientAuthCertPrivateKeyPEMFile} {
		if s != "" {
			nsecrets++
		}
	}
	if nsecrets != 1 {
		// Without the values: we may run setgid, for users who cannot read the config.
		log.Fatalf("checking passwords/keys: need exactly one of Password, ClientAuthEd25519PrivateKey and ClientAuthCertPrivateKeyPEMFile, got %d", nsecrets)
	}
	if submitconf.ClientAuthEd25519PrivateKey != "" {
		seed, err := base64.RawURLEncoding.DecodeString(submitconf.ClientAuthEd25519PrivateKey)
		xcheckf(err, "parsing ed25519 private key")
		if len(seed) != ed25519.SeedSize {
			xcheckf(fmt.Errorf("got %d bytes, need %d", len(seed), ed25519.SeedSize), "parsing ed25519 private key")
		}
		privKey := ed25519.NewKeyFromSeed(seed)
		_, cert := xminimalCert(privKey)
		submitconf.clientCert = &cert
	} else if submitconf.ClientAuthCertPrivateKeyPEMFile != "" {
		pemBuf, err := os.ReadFile(submitconf.ClientAuthCertPrivateKeyPEMFile)
		xcheckf(err, "reading pem file")
		var cert tls.Certificate
		for {
			block, rest := pem.Decode(pemBuf)
			if block == nil && len(rest) != 0 {
				log.Fatalf("leftover data in pem file")
			} else if block == nil {
				break
			}
			switch block.Type {
			case "CERTIFICATE":
				c, err := x509.ParseCertificate(block.Bytes)
				xcheckf(err, "parsing certificate")
				if cert.Leaf == nil {
					cert.Leaf = c
				}
				cert.Certificate = append(cert.Certificate, block.Bytes)
			case "PRIVATE KEY":
				if cert.PrivateKey != nil {
					log.Fatalf("cannot handle multiple private keys")
				}
				privKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
				xcheckf(err, "parsing private key")
				cert.PrivateKey = privKey
			default:
				log.Fatalf("unrecognized pem type %q, only CERTIFICATE and PRIVATE KEY allowed", block.Type)
			}
			pemBuf = rest
		}
		if len(cert.Certificate) == 0 {
			log.Fatalf("no certificate(s) found in pem file")
		}
		if cert.PrivateKey == nil {
			log.Fatalf("no private key found in pem file")
		}
		type cryptoPublicKey interface {
			Equal(x crypto.PublicKey) bool
		}
		if !cert.PrivateKey.(crypto.Signer).Public().(cryptoPublicKey).Equal(cert.Leaf.PublicKey) {
			log.Fatalf("certificate public key does not match with private key")
		}
		submitconf.clientCert = &cert
	}

	var recipient string
	if len(args) == 1 && !tflag {
		recipient, err = sendmailRecipient(args[0])
		xcheckf(err, "parsing recipient address")
	} else if !tflag || len(args) != 0 {
		log.Fatalln("need either exactly 1 recipient, or -t")
	}

	msg, recipient, err := sendmailMessage(os.Stdin, recipient)
	xcheckf(err, "reading message")

	// Message seems acceptable. We'll try to deliver it from here. If that fails, we
	// store the message in the users home directory.
	// Must only use xsavecheckf for error checking in the code below.

	xsavecheckf := func(err error, format string, args ...any) {
		if err == nil {
			return
		}
		log.Printf("submit failed: %s: %s", fmt.Sprintf(format, args...), err)
		homedir, err := os.UserHomeDir()
		xcheckf(err, "finding homedir for storing message after failed delivery")
		maildir := filepath.Join(homedir, "moxsubmit.failures")
		os.Mkdir(maildir, 0700) // Exists is no problem, failure is found during create.
		f, err := os.CreateTemp(maildir, "newmsg.")
		xcheckf(err, "creating temp file for storing message after failed delivery")
		// note: not removing the partial file if writing/closing below fails.
		_, err = f.Write([]byte(msg))
		xcheckf(err, "writing message to temp file after failed delivery")
		name := f.Name()
		err = f.Close()
		xcheckf(err, "closing message in temp file after failed delivery")
		f = nil
		log.Printf("saved message in %s", name)
		os.Exit(1)
	}

	addr := net.JoinHostPort(submitconf.Host, fmt.Sprintf("%d", submitconf.Port))
	d := net.Dialer{Timeout: 30 * time.Second}
	conn, err := d.Dial("tcp", addr)
	xsavecheckf(err, "dial submit server")

	auth := func(mechanisms []string, cs *tls.ConnectionState) (sasl.Client, error) {
		// Check explicitly configured mechanisms.
		switch submitconf.AuthMethod {
		case "EXTERNAL":
			return sasl.NewClientExternal(submitconf.Username), nil
		case "SCRAM-SHA-256-PLUS":
			if cs == nil {
				return nil, fmt.Errorf("scram plus authentication mechanism requires tls")
			}
			return sasl.NewClientSCRAMSHA256PLUS(submitconf.Username, submitconf.Password, *cs), nil
		case "SCRAM-SHA-256":
			return sasl.NewClientSCRAMSHA256(submitconf.Username, submitconf.Password, false), nil
		case "SCRAM-SHA-1-PLUS":
			if cs == nil {
				return nil, fmt.Errorf("scram plus authentication mechanism requires tls")
			}
			return sasl.NewClientSCRAMSHA1PLUS(submitconf.Username, submitconf.Password, *cs), nil
		case "SCRAM-SHA-1":
			return sasl.NewClientSCRAMSHA1(submitconf.Username, submitconf.Password, false), nil
		case "CRAM-MD5":
			return sasl.NewClientCRAMMD5(submitconf.Username, submitconf.Password), nil
		case "PLAIN":
			return sasl.NewClientPlain(submitconf.Username, submitconf.Password), nil
		case "LOGIN":
			return sasl.NewClientLogin(submitconf.Username, submitconf.Password), nil
		}

		// Try the defaults, from more to less secure.
		if cs != nil && submitconf.clientCert != nil {
			return sasl.NewClientExternal(submitconf.Username), nil
		} else if cs != nil && slices.Contains(mechanisms, "SCRAM-SHA-256-PLUS") {
			return sasl.NewClientSCRAMSHA256PLUS(submitconf.Username, submitconf.Password, *cs), nil
		} else if slices.Contains(mechanisms, "SCRAM-SHA-256") {
			return sasl.NewClientSCRAMSHA256(submitconf.Username, submitconf.Password, true), nil
		} else if cs != nil && slices.Contains(mechanisms, "SCRAM-SHA-1-PLUS") {
			return sasl.NewClientSCRAMSHA1PLUS(submitconf.Username, submitconf.Password, *cs), nil
		} else if slices.Contains(mechanisms, "SCRAM-SHA-1") {
			return sasl.NewClientSCRAMSHA1(submitconf.Username, submitconf.Password, true), nil
		} else if slices.Contains(mechanisms, "CRAM-MD5") {
			return sasl.NewClientCRAMMD5(submitconf.Username, submitconf.Password), nil
		} else if slices.Contains(mechanisms, "PLAIN") {
			return sasl.NewClientPlain(submitconf.Username, submitconf.Password), nil
		} else if slices.Contains(mechanisms, "LOGIN") {
			return sasl.NewClientLogin(submitconf.Username, submitconf.Password), nil
		}
		// No mutually supported mechanism.
		return nil, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	tlsMode := smtpclient.TLSSkip
	tlsPKIX := false
	if submitconf.TLS {
		tlsMode = smtpclient.TLSImmediate
		tlsPKIX = true
	} else if submitconf.STARTTLS {
		tlsMode = smtpclient.TLSRequiredStartTLS
		tlsPKIX = true
	} else if submitconf.RequireTLS == RequireTLSYes {
		xsavecheckf(errors.New("cannot submit with requiretls enabled without tls to submission server"), "checking tls configuration")
	}
	if submitconf.TLSInsecureSkipVerify {
		tlsPKIX = false
	}

	ourHostname, err := dns.ParseDomain(submitconf.LocalHostname)
	xsavecheckf(err, "parsing our local hostname")

	var remoteHostname dns.Domain
	if net.ParseIP(submitconf.Host) == nil {
		remoteHostname, err = dns.ParseDomain(submitconf.Host)
		xsavecheckf(err, "parsing remote hostname")
	}

	// todo: implement SRV and DANE, allowing for a simpler config file (just the email address & password)
	opts := smtpclient.Opts{
		Auth:       auth,
		RootCAs:    mox.Conf.Static.TLS.CertPool,
		ClientCert: submitconf.clientCert,
	}
	client, err := smtpclient.New(ctx, c.log.Logger, conn, tlsMode, tlsPKIX, ourHostname, remoteHostname, opts)
	xsavecheckf(err, "open smtp session")

	err = client.Deliver(ctx, submitconf.From, recipient, int64(len(msg)), strings.NewReader(msg), true, false, submitconf.RequireTLS == RequireTLSYes)
	xsavecheckf(err, "submit message")

	if err := client.Close(); err != nil {
		log.Printf("closing smtp session after message was sent: %v", err)
	}
}

// sendmailRecipient returns the address to send to: the default destination for a
// name without @, which may be a local user.
func sendmailRecipient(s string) (string, error) {
	if !strings.Contains(s, "@") {
		if submitconf.DefaultDestination == "" {
			return "", fmt.Errorf("recipient %q has no @ and no default destination configured", s)
		}
		return submitconf.DefaultDestination, nil
	}
	addrs, err := message.ParseAddressList(s)
	if err != nil {
		return "", err
	} else if len(addrs) != 1 {
		return "", fmt.Errorf("need exactly one address, got %d", len(addrs))
	}
	addr, err := smtp.ParseAddress(addrs[0].User + "@" + addrs[0].Host)
	if err != nil {
		return "", err
	}
	return addr.Pack(false), nil
}

// sendmailMessage reads the message to send. It replaces \n with \r\n, and the From
// header with the configured address. If recipient is empty, the recipient is taken
// from the To header. The recipient is returned.
//
// todo: should we also wrap lines that are too long? perhaps only if this is just text, no multipart?
// sendmailFlags returns whether -t is set, for taking the recipient from the
// message headers (only one, in To), and the arguments after the flags, which are
// ignored otherwise.
func sendmailFlags(args []string) (tflag bool, rest []string) {
	// todo: we may want to parse more flags. some invocations may not be about sending a message. for now, we'll assume sendmail is only invoked to send a message.
	for i := 0; i < len(args); i++ {
		switch s := args[i]; {
		case s == "--":
			return tflag, args[i+1:]
		case !strings.HasPrefix(s, "-"):
			return tflag, args[i:]
		case s == "-t":
			tflag = true
		case len(s) == 2 && strings.Contains("BCFfhLNOpRrVX", s[1:]):
			// These take a value, here as the next word, e.g. "-f root": not a recipient.
			i++
		}
	}
	return tflag, nil
}

func sendmailMessage(input io.Reader, recipient string) (string, string, error) {
	r := bufio.NewReader(input)
	readLine := func() (string, error) {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF || line == "" {
			return "", err
		}
		return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r") + "\r\n", nil
	}

	// Header fields, each with its continuation lines, until an empty line or EOF.
	var fields []string
	for {
		line, err := readLine()
		if err != nil && err != io.EOF {
			return "", "", err
		} else if err == io.EOF || line == "\r\n" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(fields) == 0 {
				return "", "", errors.New("message starts with a continuation line")
			}
			fields[len(fields)-1] += line
			continue
		}
		if !strings.Contains(line, ":") {
			return "", "", errors.New("invalid message, missing colon in header")
		}
		fields = append(fields, line)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "From: <%s>\r\n", submitconf.From)
	tflag := recipient == ""
	haveTo := false
	for _, field := range fields {
		name, value, _ := strings.Cut(field, ":")
		switch strings.ToLower(strings.TrimRight(name, " \t")) {
		case "from":
			continue // We already added a From header.
		case "bcc":
			continue // The recipient must not see it.
		case "to":
			haveTo = true
			if !tflag {
				break
			}
			if recipient != "" {
				return "", "", errors.New("only single To header allowed")
			}
			var err error
			recipient, err = sendmailRecipient(strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "")))
			if err != nil {
				return "", "", fmt.Errorf("parsing To header: %v", err)
			}
		}
		sb.WriteString(field)
	}
	if recipient == "" {
		return "", "", errors.New("no recipient")
	}
	if !haveTo {
		fmt.Fprintf(&sb, "To: <%s>\r\n", recipient)
	}
	if submitconf.RequireTLS == RequireTLSNo {
		sb.WriteString("TLS-Required: No\r\n")
	}
	sb.WriteString("\r\n")

	for {
		line, err := readLine()
		if err == io.EOF {
			return sb.String(), recipient, nil
		} else if err != nil {
			return "", "", err
		}
		sb.WriteString(line)
	}
}

func xminimalCert(privKey ed25519.PrivateKey) ([]byte, tls.Certificate) {
	template := &x509.Certificate{
		// Required field.
		SerialNumber: big.NewInt(time.Now().Unix()),
	}
	certBuf, err := x509.CreateCertificate(cryptorand.Reader, template, template, privKey.Public(), privKey)
	xcheckf(err, "creating minimal certificate")
	cert, err := x509.ParseCertificate(certBuf)
	xcheckf(err, "parsing certificate")
	c := tls.Certificate{
		Certificate: [][]byte{certBuf},
		PrivateKey:  privKey,
		Leaf:        cert,
	}
	return certBuf, c
}
