package webmail

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/text/encoding/ianaindex"

	"github.com/dwlfrth/muxx/dns"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/smtp"
	"github.com/dwlfrth/muxx/store"
)

// todo: we should have all needed information for messageItem in store.Message (perhaps some data in message.Part) for fast access, not having to parse the on-disk message file.

var wordDecoder = mime.WordDecoder{
	CharsetReader: func(charset string, r io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "", "us-ascii", "utf-8":
			return r, nil
		}
		enc, _ := ianaindex.MIME.Encoding(charset)
		if enc == nil {
			enc, _ = ianaindex.IANA.Encoding(charset)
		}
		if enc == nil {
			return r, fmt.Errorf("unknown charset %q", charset)
		}
		return enc.NewDecoder().Reader(r), nil
	},
}

// todo: mime.FormatMediaType does not wrap long lines. should do it ourselves, and split header into several parts (if commonly supported).

func messageItemMoreHeaders(moreHeaders []string, pm ParsedMessage) (l [][2]string) {
	for _, k := range moreHeaders {
		k = textproto.CanonicalMIMEHeaderKey(k)
		for _, v := range pm.Headers[k] {
			l = append(l, [2]string{k, v})
		}
	}
	return l
}

// messageItem returns the data for m in the message list.
func messageItem(log mlog.Log, m store.Message, state *msgState, moreHeaders []string) (MessageItem, error) {
	headers := len(moreHeaders) > 0
	pm, err := parsedMessage(log, &m, state, false, true, headers)
	if err != nil && errors.Is(err, message.ErrHeader) && headers {
		log.Debugx("load message item without parsing headers after error", err, slog.Int64("msgid", m.ID))
		pm, err = parsedMessage(log, &m, state, false, true, false)
	}
	if err != nil {
		return MessageItem{}, fmt.Errorf("parsing message %d for item: %v", m.ID, err)
	}
	// Clear largish unused data.
	m.MsgPrefix = nil
	m.ParsedBuf = nil
	l := messageItemMoreHeaders(moreHeaders, pm)
	return MessageItem{m, pm.envelope, pm.attachments, pm.isSigned, pm.isEncrypted, true, l}, nil
}

// parsedMessage parses m, only as far as needed: full for viewing the message, msgitem
// for the message list, msgitemHeaders for a message list with extra headers.
func parsedMessage(log mlog.Log, m *store.Message, state *msgState, full, msgitem, msgitemHeaders bool) (pm ParsedMessage, rerr error) {
	pm.ViewMode = store.ModeText // Valid default, in case this makes it to frontend.

	if full || msgitem || state.newPreviews != nil && m.Preview == nil {
		if !state.ensurePart(*m, true) {
			return pm, state.err
		}
		if full {
			pm.Part = *state.part
		}
	} else {
		if !state.ensurePart(*m, false) {
			return pm, state.err
		}
	}
	if state.newPreviews != nil && m.Preview == nil {
		s, err := state.part.Preview(log)
		if err != nil {
			log.Infox("generating preview", err, slog.Int64("msgid", m.ID))
		}
		// Set preview on m now, and let it be saved later on.
		m.Preview = &s
		state.newPreviews[m.ID] = s
	}

	// todo: we should store this form in message.Part, requires a data structure update.

	convertAddrs := func(l []message.Address) []MessageAddress {
		r := make([]MessageAddress, len(l))
		for i, a := range l {
			d, err := dns.ParseDomain(a.Host)
			if err != nil {
				log.Debugx("parsing domain of address", err)
				d = dns.Domain{ASCII: a.Host}
			}
			r[i] = MessageAddress{a.Name, a.User, d}
		}
		return r
	}

	if full || msgitem {
		env := MessageEnvelope{}
		if state.part.Envelope != nil {
			e := *state.part.Envelope
			env.Date = e.Date
			env.Subject = e.Subject
			env.InReplyTo = e.InReplyTo
			env.MessageID = e.MessageID
			env.From = convertAddrs(e.From)
			env.Sender = convertAddrs(e.Sender)
			env.ReplyTo = convertAddrs(e.ReplyTo)
			env.To = convertAddrs(e.To)
			env.CC = convertAddrs(e.CC)
			env.BCC = convertAddrs(e.BCC)
		}
		pm.envelope = env
	}

	if (full || msgitemHeaders) && state.part.BodyOffset > 0 {
		hdrs, err := state.part.Header()
		if err != nil {
			return ParsedMessage{}, fmt.Errorf("parsing headers: %w", err)
		}
		pm.Headers = hdrs

		pm.ListReplyAddress = parseListPostAddress(hdrs.Get("List-Post"))
	} else {
		pm.Headers = map[string][]string{}
	}

	pm.Texts = []string{}

	// We track attachments from multipart/mixed differently from other attachments.
	// The others are often inline, sometimes just some logo's in HTML alternative
	// messages. We want to have our mixed attachments at the start of the list, but
	// our descent-first parsing would result in inline messages first in the typical
	// message.
	var attachmentsMixed []Attachment
	var attachmentsOther []Attachment

	addAttachment := func(a Attachment, isMixed bool) {
		if isMixed {
			attachmentsMixed = append(attachmentsMixed, a)
		} else {
			attachmentsOther = append(attachmentsOther, a)
		}
	}

	// todo: how should we handle messages where a user prefers html, and we want to show it, but it's a DSN that also has textual-only parts? e.g. gmail's dsn where the first part is multipart/related with multipart/alternative, and second part is the regular message/delivery-status. we want to display both the html and the text.

	var usePart func(p message.Part, index int, parent *message.Part, path []int, parentMixed bool)
	// For all text parts of the message together: each part costs the browser memory.
	textLeft := int64(2 * 1024 * 1024)
	addText := func(p message.Part, path []int, maxSize int64) {
		if !full {
			return
		}
		maxSize = min(maxSize, textLeft)
		text, err := readText(p.ReaderUTF8OrBinary(), maxSize)
		if err != nil {
			rerr = fmt.Errorf("reading text part: %v", err)
			return
		}
		textLeft -= min(int64(len(text)), maxSize)
		pm.Texts = append(pm.Texts, text)
		pm.TextPaths = append(pm.TextPaths, path)
	}
	usePart = func(p message.Part, index int, parent *message.Part, path []int, parentMixed bool) {
		mt := p.MediaType + "/" + p.MediaSubType
		newParentMixed := mt == "MULTIPART/MIXED"
		for i, sp := range p.Parts {
			if mt == "MULTIPART/SIGNED" && i >= 1 {
				continue
			}
			usePart(sp, i, &p, append(slices.Clone(path), i), newParentMixed)
		}
		switch mt {
		case "TEXT/PLAIN", "/":
			if attached, name := attachment(log, p); attached {
				addAttachment(Attachment{path, name, p}, parentMixed)
				return
			}
			addText(p, path, textLeft)

		case "TEXT/HTML":
			if attached, name := attachment(log, p); attached {
				addAttachment(Attachment{path, name, p}, parentMixed)
				return
			}
			pm.HasHTML = true
			if full && pm.HTMLPath == nil {
				pm.HTMLPath = path
			}

		default:
			// todo: see if there is a common nesting messages that are both signed and encrypted.
			if parent == nil && mt == "MULTIPART/SIGNED" {
				pm.isSigned = true
			}
			if parent == nil && mt == "MULTIPART/ENCRYPTED" {
				pm.isEncrypted = true
			}
			// todo: possibly do not include anything below multipart/alternative that starts with text/html, they may be cids. perhaps have a separate list of attachments for the text vs html version?
			if p.MediaType != "MULTIPART" {
				var parentct string
				if parent != nil {
					parentct = parent.MediaType + "/" + parent.MediaSubType
				}

				// Recognize DSNs.
				if parentct == "MULTIPART/REPORT" && index == 1 && (mt == "MESSAGE/GLOBAL-DELIVERY-STATUS" || mt == "MESSAGE/DELIVERY-STATUS") {
					addText(p, path, 1024*1024)
					return
				}
				if parentct == "MULTIPART/REPORT" && index == 2 && (mt == "MESSAGE/GLOBAL-HEADERS" || mt == "TEXT/RFC822-HEADERS") {
					addText(p, path, 1024*1024)
					return
				}
				if parentct == "MULTIPART/REPORT" && index == 2 && (mt == "MESSAGE/GLOBAL" || mt == "TEXT/RFC822") {
					addAttachment(Attachment{path, "original.eml", p}, parentMixed)
					return
				}

				_, name := attachment(log, p)
				if name == "" && p.ContentDisposition == nil && (full || msgitem) {
					// Messages parsed by old versions don't have the disposition stored.
					h, err := p.Header()
					if err != nil {
						log.Debugx("parsing attachment headers", err, slog.Int64("msgid", m.ID))
					}
					cd := h.Get("Content-Disposition")
					p.ContentDisposition = &cd
					_, name = attachment(log, p)
				}
				addAttachment(Attachment{path, name, p}, parentMixed)
			}
		}
	}
	usePart(*state.part, -1, nil, []int{}, false)

	pm.attachments = []Attachment{}
	pm.attachments = append(pm.attachments, attachmentsMixed...)
	pm.attachments = append(pm.attachments, attachmentsOther...)

	if rerr == nil {
		pm.ID = m.ID
	}
	return
}

// attachment returns whether the part is marked as attachment, and its filename: the
// same as when it is downloaded, so a file cannot be shown under another name
// than it is saved with.
func attachment(log mlog.Log, p message.Part) (attached bool, filename string) {
	disp, filename, err := p.DispositionFilename()
	if err != nil {
		log.Debugx("parsing disposition/filename", err)
	}
	return strings.EqualFold(disp, "attachment"), filename
}

// parseListPostAddress parses a List-Post header, returning an address if it could be found, and nil otherwise.
func parseListPostAddress(s string) *MessageAddress {
	/*
		Examples:
		List-Post: <mailto:list@host.com>
		List-Post: <mailto:moderator@host.com> (Postings are Moderated)
		List-Post: <mailto:moderator@host.com?subject=list%20posting>
		List-Post: NO (posting not allowed on this list)
		List-Post: <https://groups.google.com/group/golang-dev/post>, <mailto:golang-dev@googlegroups.com>
	*/
	for _, addr := range parseListURLs(s) {
		if strings.HasPrefix(addr, "mailto:") {
			u, err := url.Parse(addr)
			if err != nil {
				return nil
			}
			addr, err := smtp.ParseAddress(u.Opaque)
			if err != nil {
				return nil
			}
			return &MessageAddress{User: addr.Localpart.String(), Domain: addr.Domain}
		}
	}
	return nil
}

// parseListURLs returns the URLs in a List-* header, in order of preference: each
// between "<" and ">", separated by commas. ../rfc/2369:107
func parseListURLs(s string) (l []string) {
	s = strings.TrimSpace(s)
	for strings.HasPrefix(s, "<") {
		u, ns, found := strings.Cut(s[1:], ">")
		if !found {
			break
		}
		l = append(l, strings.Join(strings.Fields(u), "")) // Whitespace inside is to be ignored.
		s = strings.TrimSpace(ns)
		s = strings.TrimPrefix(s, ",")
		s = strings.TrimSpace(s)
	}
	return l
}

// readText reads a text part to show, cut after max bytes with a note: an error
// made a message with a longer text part impossible to open.
func readText(r io.Reader, max int64) (string, error) {
	buf, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return "", err
	}
	if int64(len(buf)) > max {
		return string(buf[:max]) + "\n\n[Cut, too long to show: download the part to see all of it.]\n", nil
	}
	return string(buf), nil
}
