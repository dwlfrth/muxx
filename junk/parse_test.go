package junk

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
)

func FuzzParseMessage(f *testing.F) {
	f.Add("")
	add := func(p string) {
		buf, err := os.ReadFile(p)
		if err != nil {
			f.Fatalf("reading file %q: %v", p, err)
		}
		f.Add(string(buf))
	}
	add(filepath.FromSlash("../testdata/junk/parse.eml"))
	add(filepath.FromSlash("../testdata/junk/parse2.eml"))
	add(filepath.FromSlash("../testdata/junk/parse3.eml"))

	// Each fuzzing worker process runs this setup: shared files made all but one fail.
	dir := f.TempDir()
	dbPath := filepath.Join(dir, "parse.db")
	bloomPath := filepath.Join(dir, "parse.bloom")
	params := Params{Twograms: true}
	log := mlog.New("junk", nil)
	jf, err := NewFilter(ctxbg, log, params, dbPath, bloomPath)
	if err != nil {
		f.Fatalf("new filter: %v", err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		jf.tokenizeMail(s)
	})
}

// TestParseMessageBudget checks that only the first maxParseText bytes of a
// message's text are tokenized, over all its parts: each distinct word is kept in
// memory, so a large message of distinct words took GBs.
func TestParseMessageBudget(t *testing.T) {
	// Two text parts of 4 MB of distinct words each.
	var sb strings.Builder
	sb.WriteString("Content-Type: multipart/mixed; boundary=b\r\n\r\n")
	n := 0
	for part := range 2 {
		sb.WriteString("--b\r\nContent-Type: text/plain\r\n\r\n")
		for l := sb.Len(); sb.Len()-l < 4<<20; n++ {
			// Letters only, alternating, so the tokenizer keeps each as a word.
			sb.WriteString("wa")
			for _, d := range fmt.Sprintf("%d%d", part, n) {
				sb.WriteByte("bcdfghjklm"[d-'0'])
				sb.WriteByte('a')
			}
			if n%10 == 9 {
				sb.WriteString("\r\n")
			} else {
				sb.WriteString(" ")
			}
		}
		sb.WriteString("\r\n")
	}
	sb.WriteString("--b--\r\n")
	msg := sb.String()

	f := &Filter{Params: Params{Onegrams: true}, log: mlog.New("junk", nil)}
	p, err := message.EnsurePart(f.log.Logger, false, strings.NewReader(msg), int64(len(msg)))
	if err != nil {
		t.Fatalf("parsing message: %v", err)
	}
	words, err := f.ParseMessage(p)
	if err != nil {
		t.Fatalf("parsing words: %v", err)
	}
	// Words are over 10 bytes with their space.
	if len(words) > maxParseText/10 {
		t.Fatalf("got %d words, from %d words in the message; want at most %d", len(words), n, maxParseText/10)
	}
	if len(words) < maxParseText/20 {
		t.Fatalf("got %d words, want words from the first %d bytes", len(words), maxParseText)
	}
}

// TestHiddenSpam checks that the words of a message are found when text before
// them uses the budget, and when the message cannot be parsed.
func TestHiddenSpam(t *testing.T) {
	log := mlog.New("junk", nil)
	params := Params{Onegrams: true, MaxPower: 0.01, TopWords: 10, IgnoreWords: 0.1, RareWords: 1}
	dir := t.TempDir()
	f, err := NewFilter(ctxbg, log, params, filepath.Join(dir, "f.db"), filepath.Join(dir, "f.bloom"))
	tcheck(t, err, "new filter")
	defer f.Close()
	ham := strings.Fields("meeting agenda quarterly budget review project schedule lunch thanks regards")
	spam := strings.Fields("viagra casino jackpot bitcoin winner lottery pharmacy discount crypto prize")
	set := func(l []string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, w := range l {
			m[w] = struct{}{}
		}
		return m
	}
	for range 20 {
		tcheck(t, f.Train(ctxbg, true, set(ham)), "train ham")
		tcheck(t, f.Train(ctxbg, false, set(spam)), "train spam")
	}
	tcheck(t, f.Save(), "save")

	// Words the filter has not seen, on short lines.
	var pad strings.Builder
	for i := 0; pad.Len() < 2*maxParseText; i++ {
		fmt.Fprintf(&pad, "wa%s\r\n", strings.Map(func(r rune) rune { return 'b' + r - '0' }, fmt.Sprint(i)))
	}
	spamHTML := "<html><body>" + strings.Join(spam, " ") + "</body></html>"
	hdr := "From: a@x.example\r\nSubject: hello\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n"
	html := "--b\r\nContent-Type: text/html\r\n\r\n" + spamHTML + "\r\n"
	for _, c := range []struct{ name, msg string }{
		{"padding before html", hdr + "--b\r\nContent-Type: text/plain\r\n\r\n" + pad.String() + "\r\n" + html + "--b--\r\n"},
		{"long line", hdr + "--b\r\nContent-Type: text/plain\r\n\r\n" + strings.Repeat("q", 9*1024) + "\r\n" + html + "--b--\r\n"},
		{"no closing boundary", hdr + "--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n" + html},
		{"no closing boundary, base64", hdr + "--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64Lines(spamHTML, 40) + "\r\n"},
		{"no closing boundary, base64 in lines of 75", hdr + "--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64Lines(spamHTML, 75) + "\r\n"},
		{"no closing boundary, quoted-printable", hdr + "--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + qpAll(spamHTML) + "\r\n"},
		{"no content-type", "From: a@x.example\r\nSubject: hello\r\n\r\n" + strings.Join(spam, " ") + "\r\n"},
		{"too many parts", hdr + strings.Repeat("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n", 1001) + html + "--b--\r\n"},
	} {
		r, err := f.ClassifyMessageReader(ctxbg, strings.NewReader(c.msg), int64(len(c.msg)))
		tcheck(t, err, c.name)
		if r.Probability < 0.9 {
			t.Fatalf("%s: got spam probability %.3f, expected over 0.9", c.name, r.Probability)
		}
		// Past the budget, words the filter does not know are not kept.
		if len(r.Words) > maxParseText/5 {
			t.Fatalf("%s: got %d words, expected at most those of the first %d bytes", c.name, len(r.Words), maxParseText)
		}
	}
}

// TestParseMessageReuse checks that a filter used for many messages, as import and
// retraining do, keeps all header words of a message after a large one.
func TestParseMessageReuse(t *testing.T) {
	f := &Filter{Params: Params{Onegrams: true}, log: mlog.New("junk", nil)}
	parse := func(m string) map[string]struct{} {
		t.Helper()
		p, err := message.EnsurePart(f.log.Logger, false, strings.NewReader(m), int64(len(m)))
		tcheck(t, err, "parse message")
		words, err := f.ParseMessage(p)
		tcheck(t, err, "parse words")
		return words
	}
	parse("Subject: big\r\n\r\n" + strings.Repeat("word\r\n", 2*maxParseText/6))
	words := parse("Subject: quarterly meeting\r\n\r\nagenda\r\n")
	if _, ok := words["Subject:quarterly"]; !ok {
		t.Fatalf("words after a large message %v, expected Subject:quarterly", words)
	}
}

// TestHTMLHidden checks that text a mail client shows is read: an element that
// ends SVG or MathML content for a browser, such as <br>, did not end it for the
// filter, which skipped the text after it. CSS and scripts are still skipped.
func TestHTMLHidden(t *testing.T) {
	f := &Filter{Params: Params{Onegrams: true}, log: mlog.New("junk", nil)}
	for _, tc := range []struct {
		html  string
		shown bool
	}{
		{"<p>lottery</p>", true},
		{"<svg><br>lottery", true},
		{"<svg><img src=x>lottery", true},
		{"<svg><style><br>lottery", true},
		{"<math><style><img src=x>lottery", true},
		{"<svg><script><br>lottery", true},
		{"<style>lottery</style>", false},
		{"<script>lottery</script>", false},
		{"<svg></svg><style>lottery</style>", false},
	} {
		words := map[string]struct{}{}
		if err := f.tokenizeHTML(strings.NewReader(tc.html), words); err != nil {
			t.Fatalf("tokenize: %v", err)
		}
		if _, ok := words["lottery"]; ok != tc.shown {
			t.Errorf("%s: word read %v, expected %v", tc.html, ok, tc.shown)
		}
	}
}

// base64Lines returns s in base64, in lines of n characters, so words cross lines,
// and for an n that is not a multiple of 4, so do the groups of 4 characters.
func base64Lines(s string, n int) string {
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	var sb strings.Builder
	for len(enc) > n {
		sb.WriteString(enc[:n] + "\r\n")
		enc = enc[n:]
	}
	return sb.String() + enc
}

// qpAll returns s in quoted-printable with every byte encoded.
func qpAll(s string) string {
	var sb strings.Builder
	for i, c := range []byte(s) {
		if i > 0 && i%20 == 0 {
			sb.WriteString("=\r\n")
		}
		fmt.Fprintf(&sb, "=%02X", c)
	}
	return sb.String()
}
