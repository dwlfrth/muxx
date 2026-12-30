package junk

// see https://en.wikipedia.org/wiki/Naive_Bayes_spam_filtering
// - todo: better html parsing?
// - todo: try reading text in pdf?
// - todo: try to detect language, have words per language? can be in the same dictionary. currently my dictionary is biased towards treating english as spam.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/textproto"
	"os"
	"strings"
	"unicode"

	"golang.org/x/net/html"

	"go.etcd.io/bbolt"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
)

func (f *Filter) tokenizeMail(path string) (bool, map[string]struct{}, error) {
	mf, err := os.Open(path)
	if err != nil {
		return false, nil, err
	}
	defer func() {
		err := mf.Close()
		f.log.Check(err, "closing message file")
	}()
	fi, err := mf.Stat()
	if err != nil {
		return false, nil, err
	}
	p, _ := message.EnsurePart(f.log.Logger, false, mf, fi.Size())
	words, err := f.ParseMessage(p)
	return true, words, err
}

// maxParseText is how much text of a message ParseMessage keeps all words of,
// for all its parts together. Each distinct word is kept in memory: the whole of
// a 100 MB message of distinct words took 1.6 GB. Past it, only words the filter
// already knows are kept: they are all it classifies by, so text at the start
// cannot hide the rest, and they are limited by what it was trained on.
const maxParseText = 1024 * 1024

// textBudget reads from r until the filter's budget of text is used.
type textBudget struct {
	r io.Reader
	f *Filter
}

func (t textBudget) Read(buf []byte) (int, error) {
	left := maxParseText - t.f.textRead
	if left <= 0 {
		return 0, io.EOF
	}
	if int64(len(buf)) > left {
		buf = buf[:left]
	}
	n, err := t.r.Read(buf)
	t.f.textRead += int64(n)
	return n, err
}

// MessageWords returns the words of the message in r, as ParseMessage. It does not
// need the filter's database, so a large message can be read before opening it,
// without keeping others waiting for it. bloomPath is the filter's file of known
// words. A message with an invalid Content-Type returns message.ErrBadContentType.
func MessageWords(log mlog.Log, params Params, bloomPath string, r io.ReaderAt, size int64) (map[string]struct{}, error) {
	m, err := message.EnsurePart(log.Logger, false, r, size)
	if errors.Is(err, message.ErrBadContentType) {
		return nil, err
	}
	f := &Filter{Params: params, log: log, bloomPath: bloomPath}
	return f.ParseMessage(m)
}

// ParseMessage reads a mail and returns a map with words.
func (f *Filter) ParseMessage(p message.Part) (map[string]struct{}, error) {
	// Reset first: a filter is reused for many messages, and header words count
	// as read within the budget.
	f.textRead = 0
	metaWords := map[string]struct{}{}
	textWords := map[string]struct{}{}
	htmlWords := map[string]struct{}{}

	hdrs, err := p.Header()
	if err != nil {
		return nil, fmt.Errorf("parsing headers: %v", err)
	}

	// Add words from the header, annotated with <field>+":".
	// todo: add whether header is dkim-verified?
	for k, l := range hdrs {
		for _, h := range l {
			switch k {
			case "From", "To", "Cc", "Bcc", "Reply-To", "Subject", "Sender", "Return-Path":
			// case "Subject", "To":
			default:
				continue
			}
			words := map[string]struct{}{}
			f.tokenizeText(strings.NewReader(h), words)
			for w := range words {
				if len(w) <= 3 {
					continue
				}
				s := k + ":" + w
				if len(s) > bbolt.MaxKeySize {
					continue
				}
				metaWords[s] = struct{}{}
			}
		}
	}

	if err := f.mailParse(p, hdrs, textWords, htmlWords); err != nil {
		return nil, fmt.Errorf("parsing message: %w", err)
	}

	for w := range metaWords {
		textWords[w] = struct{}{}
	}
	for w := range htmlWords {
		textWords[w] = struct{}{}
	}

	return textWords, nil
}

// mailParse looks through the mail for the first text and html parts, and tokenizes their words.
// hdrs is the header of p, for the top-level part only.
func (f *Filter) mailParse(p message.Part, hdrs textproto.MIMEHeader, textWords, htmlWords map[string]struct{}) error {
	if f.textRead >= maxParseText && !f.knownWords() {
		return nil
	}
	ct := p.MediaType + "/" + p.MediaSubType

	if ct == "TEXT/HTML" {
		return f.tokenizePart(p.ReaderUTF8OrBinary(), true, htmlWords)
	}
	// Without Content-Type, a part is text/plain (RFC 2045, section 5.2).
	if ct == "/" || strings.HasPrefix(ct, "TEXT/") {
		return f.tokenizePart(p.ReaderUTF8OrBinary(), false, textWords)
	}
	// A message that could not be parsed is a single application/octet-stream part.
	// Its body is read as text, so a message made to fail parsing does not hide its
	// words.
	if ct == "APPLICATION/OCTET-STREAM" && hdrs != nil {
		hct := strings.ToLower(strings.TrimSpace(hdrs.Get("Content-Type")))
		if hct == "" || strings.HasPrefix(hct, "text/") || strings.HasPrefix(hct, "multipart/") || strings.HasPrefix(hct, "message/") {
			// Also as its parts may be encoded, which hides their words in the raw text.
			for _, r := range []io.Reader{p.RawReader(), quotedprintable.NewReader(p.RawReader()), &base64Text{br: bufio.NewReader(p.RawReader())}} {
				if err := f.tokenizePart(noError{r}, false, textWords); err != nil {
					return err
				}
			}
			return nil
		}
	}
	if p.Message != nil {
		// Nested message, happens for forwarding.
		if err := p.SetMessageReaderAt(); err != nil {
			return fmt.Errorf("setting reader on nested message: %w", err)
		}
		return f.mailParse(*p.Message, nil, textWords, htmlWords)
	}
	for _, sp := range p.Parts {
		if err := f.mailParse(sp, nil, textWords, htmlWords); err != nil {
			return err
		}
	}
	return nil
}

// noError ends the text at an error: it is a guess at an encoding, of a message
// the sender made.
type noError struct{ io.Reader }

func (r noError) Read(buf []byte) (int, error) {
	n, err := r.Reader.Read(buf)
	if err != nil {
		err = io.EOF
	}
	return n, err
}

// base64Text reads the decoded text of the lines that are base64, as the lines of
// an encoded part are. Lines after each other are one text: words, and the groups
// of 4 characters, cross lines.
type base64Text struct {
	br   *bufio.Reader
	buf  []byte
	rest []byte // Up to 3 characters of the lines so far, for the next.
	was  bool   // Previous line was base64.
}

func (r *base64Text) Read(buf []byte) (int, error) {
	for len(r.buf) == 0 {
		// A longer line comes in pieces.
		line, err := r.br.ReadSlice('\n')
		if len(line) == 0 && err != nil {
			return 0, err
		}
		enc := append(r.rest, bytes.TrimRight(line, "\r\n")...)
		whole := len(enc) &^ 3
		dst := make([]byte, base64.StdEncoding.DecodedLen(whole))
		n, err := base64.StdEncoding.Decode(dst, enc[:whole])
		if err == nil && len(enc) > len(r.rest) {
			r.buf, r.rest, r.was = dst[:n], bytes.Clone(enc[whole:]), true
		} else {
			if r.was {
				r.buf = []byte("\n")
			}
			r.rest, r.was = nil, false
		}
	}
	n := copy(buf, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// tokenizePart adds the words of the text in r: all words until the budget is
// used, known words after it. After the budget, HTML is read as text: the HTML
// tokenizer holds a whole text token in memory.
func (f *Filter) tokenizePart(r io.Reader, isHTML bool, words map[string]struct{}) error {
	var err error
	if isHTML {
		err = f.tokenizeHTML(textBudget{r, f}, words)
	} else {
		err = f.tokenizeText(textBudget{r, f}, words)
	}
	if err != nil || f.textRead < maxParseText || !f.knownWords() {
		return err
	}
	return f.tokenizeText(r, words)
}

// knownWords loads the bloom filter of known words, for reading past the budget.
// Without one, nothing is read past the budget. It is read without lock: a
// training writing it at the same time only adds bits.
func (f *Filter) knownWords() bool {
	return f.bloomPath != "" && f.ensureBloom() == nil
}

// looksRandom returns whether s has a long stretch of consonants.
func looksRandom(s string) bool {
	// Random strings, eg 2fvu9stm9yxhnlu. ASCII only and many consonants in a stretch.
	stretch := 0
	const consonants = "bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ23456789" // 0 and 1 may be used as o and l/i
	stretches := 0
	for _, c := range s {
		if c >= 0x80 {
			return false
		}
		if strings.ContainsRune(consonants, c) {
			stretch++
			continue
		}
		if stretch >= 6 {
			stretches++
		}
		stretch = 0
	}
	if stretch >= 6 {
		stretches++
	}
	return stretches > 0
}

func looksNumeric(s string) bool {
	s = strings.TrimPrefix(s, "0x") // Hexadecimal.
	var digits, hex, other, digitstretch, maxdigitstretch int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digits++
			digitstretch++
			continue
		} else if c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			hex++
		} else {
			other++
		}
		if digitstretch > maxdigitstretch {
			maxdigitstretch = digitstretch
		}
	}
	if digitstretch > maxdigitstretch {
		maxdigitstretch = digitstretch
	}
	return maxdigitstretch >= 4 || other == 0 && maxdigitstretch >= 3
}

func (f *Filter) tokenizeText(r io.Reader, words map[string]struct{}) error {
	b := &strings.Builder{}
	var prev string
	var prev2 string

	wordAdd := func(s string) {
		if len(s) > bbolt.MaxKeySize {
			return
		}
		if f.textRead >= maxParseText && (f.bloom == nil || !f.bloom.Has(s)) {
			return
		}
		words[s] = struct{}{}
	}

	add := func() {
		defer b.Reset()
		if b.Len() <= 2 {
			return
		}

		s := b.String()
		s = strings.Trim(s, "'")
		var nondigit bool
		for _, c := range s {
			if !unicode.IsDigit(c) {
				nondigit = true
				break
			}
		}

		if !(nondigit && len(s) > 2) {
			return
		}

		if looksRandom(s) {
			return
		}
		if looksNumeric(s) {
			return
		}

		// todo: do something for URLs, parse them? keep their domain only?

		if f.Threegrams && prev2 != "" && prev != "" {
			wordAdd(prev2 + " " + prev + " " + s)
		}
		if f.Twograms && prev != "" {
			wordAdd(prev + " " + s)
		}
		if f.Onegrams {
			wordAdd(s)
		}
		prev2 = prev
		prev = s
	}

	br := bufio.NewReader(r)

	peekLetter := func() bool {
		c, _, err := br.ReadRune()
		if err == nil {
			err = br.UnreadRune()
		}
		return err == nil && unicode.IsLetter(c)
	}

	for {
		c, _, err := br.ReadRune()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && (c != '\'' || b.Len() > 0 && peekLetter()) {
			add()
		} else if b.Len() <= bbolt.MaxKeySize {
			// Longer words are not kept, see wordAdd.
			b.WriteRune(unicode.ToLower(c))
		}
	}
	add()
	return nil
}

// tokenizeHTML parses html, and tokenizes its text into words.
func (f *Filter) tokenizeHTML(r io.Reader, words map[string]struct{}) error {
	return f.tokenizeText(&htmlTextReader{t: html.NewTokenizer(r)}, words)
}

type htmlTextReader struct {
	t        *html.Tokenizer
	tagStack []string
	foreign  int    // Number of svg and math elements in tagStack.
	buf      []byte // Remaining text of current token, valid until the next token.
	err      error
}

func (r *htmlTextReader) Read(buf []byte) (n int, err error) {
	// todo: deal with invalid html better. the tokenizer is just tokenizing, we need to fix up the nesting etc. eg, rules say some elements close certain open elements.
	// todo: deal with inline elements? they shouldn't cause a word break.

	give := func(nbuf []byte) (int, error) {
		n := copy(buf, nbuf)
		r.buf = nbuf[n:]
		return n, nil
	}

	if len(r.buf) > 0 {
		return give(r.buf)
	}
	if r.err != nil {
		return 0, r.err
	}

	for {
		switch r.t.Next() {
		case html.ErrorToken:
			r.err = r.t.Err()
			return 0, r.err
		case html.TextToken:
			// Within svg and math, style and script are regular elements for a browser: an
			// element in them, e.g. <br>, returns to HTML, and the text after it is shown.
			if len(r.tagStack) > 0 && r.foreign == 0 {
				switch r.tagStack[len(r.tagStack)-1] {
				case "script", "style":
					continue
				}
			}
			buf := r.t.Text()
			if len(buf) > 0 {
				return give(buf)
			}
		case html.StartTagToken:
			tagBuf, moreAttr := r.t.TagName()
			tag := string(tagBuf)
			if tag == "img" && moreAttr {
				var key, val []byte
				for moreAttr {
					key, val, moreAttr = r.t.TagAttr()
					if string(key) == "alt" && len(val) > 0 {
						return give(val)
					}
				}
			}

			// Empty elements, https://developer.mozilla.org/en-US/docs/Glossary/Empty_element
			switch tag {
			case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr":
				continue
			}

			r.tagStack = append(r.tagStack, tag)
			if tag == "svg" || tag == "math" {
				r.foreign++
			}
		case html.EndTagToken:
			if len(r.tagStack) > 0 {
				tag := r.tagStack[len(r.tagStack)-1]
				if tag == "svg" || tag == "math" {
					r.foreign--
				}
				r.tagStack = r.tagStack[:len(r.tagStack)-1]
			}
		case html.SelfClosingTagToken:
		case html.CommentToken:
		case html.DoctypeToken:
		}
	}
}
