// Package reportmsg composes the messages for outgoing DMARC and TLS reports.
package reportmsg

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"os"
	"time"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/moxio"
	"github.com/dwlfrth/muxx/moxvar"
	"github.com/dwlfrth/muxx/smtp"
)

// Message is a message with a report to compose.
type Message struct {
	From       smtp.Address
	Recipients []message.NameAddress
	Subject    string
	Headers    [][2]string // Additional headers, as name and value.
	Text       string      // Text for humans, lines ending with "\n".

	// If set, the message is a multipart with the text and this file as attachment.
	Attachment       *os.File
	AttachmentHeader textproto.MIMEHeader // Content-Transfer-Encoding base64 is added.
	MultipartType    string               // E.g. "multipart/mixed", with any parameters but the boundary.
}

// Composed has the properties of a composed message needed for queueing it.
type Composed struct {
	Has8bit   bool
	SMTPUTF8  bool
	MessageID string
}

// MailtoAddress returns the address of a mailto URI in a DMARC or TLSRPT record,
// in which special characters are percent-encoded. ../rfc/6068:178
func MailtoAddress(u *url.URL) (smtp.Address, error) {
	s, err := url.PathUnescape(u.Opaque)
	if err != nil {
		return smtp.Address{}, err
	}
	return smtp.ParseAddress(s)
}

// Compose writes the message to mf. Callers add the DKIM signature.
func Compose(mf *os.File, m Message) (c Composed, rerr error) {
	// We only use smtputf8 if we have to, with a utf-8 localpart. For IDNA, we use ASCII domains.
	smtputf8 := m.From.Localpart.IsInternational()
	for _, r := range m.Recipients {
		smtputf8 = smtputf8 || r.Address.Localpart.IsInternational()
	}

	xc := message.NewComposer(mf, 100*1024*1024, smtputf8)
	defer func() {
		x := recover()
		if x == nil {
			return
		}
		if err, ok := x.(error); ok && errors.Is(err, message.ErrCompose) {
			rerr = err
			return
		}
		panic(x)
	}()

	xc.HeaderAddrs("From", []message.NameAddress{{Address: m.From}})
	xc.HeaderAddrs("To", m.Recipients)
	xc.Subject(m.Subject)
	for _, h := range m.Headers {
		xc.Header(h[0], h[1])
	}
	messageID := fmt.Sprintf("<%s>", mox.MessageIDGen(xc.SMTPUTF8))
	xc.Header("Message-Id", messageID)
	xc.Header("Date", time.Now().Format(message.RFC5322Z))
	xc.Header("User-Agent", moxvar.ProductName())
	xc.Header("Auto-Submitted", "auto-generated") // ../rfc/3834:763
	xc.Header("MIME-Version", "1.0")

	textBody, ct, cte := xc.TextPart("plain", m.Text)
	if m.Attachment == nil {
		xc.Header("Content-Type", ct)
		xc.Header("Content-Transfer-Encoding", cte)
		xc.Line()
		_, err := xc.Write(textBody)
		xc.Checkf(err, "writing text")
	} else {
		mp := multipart.NewWriter(xc)
		xc.Header("Content-Type", fmt.Sprintf(`%s; boundary="%s"`, m.MultipartType, mp.Boundary()))
		xc.Line()

		textHdr := textproto.MIMEHeader{}
		textHdr.Set("Content-Type", ct)
		textHdr.Set("Content-Transfer-Encoding", cte)
		textp, err := mp.CreatePart(textHdr)
		xc.Checkf(err, "adding text part to message")
		_, err = textp.Write(textBody)
		xc.Checkf(err, "writing text part")

		m.AttachmentHeader.Set("Content-Transfer-Encoding", "base64")
		ap, err := mp.CreatePart(m.AttachmentHeader)
		xc.Checkf(err, "adding report to message")
		wc := moxio.Base64Writer(ap)
		_, err = io.Copy(wc, &moxio.AtReader{R: m.Attachment})
		xc.Checkf(err, "adding attachment")
		err = wc.Close()
		xc.Checkf(err, "flushing attachment")

		err = mp.Close()
		xc.Checkf(err, "closing multipart")
	}

	xc.Flush()
	return Composed{xc.Has8bit, xc.SMTPUTF8, messageID}, nil
}
