package store

import (
	"strings"
	"testing"

	"github.com/dwlfrth/muxx/message"
)

func TestWordSearch(t *testing.T) {
	const header = "Subject: Hello\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
	test := func(body string, words, notWords []string, headerToo, exp bool) {
		t.Helper()
		msg := header + body
		p, err := message.EnsurePart(pkglog.Logger, false, strings.NewReader(msg), int64(len(msg)))
		tcheck(t, err, "parse message")
		ws := PrepareWordSearch(words, notWords)
		match, err := ws.MatchPart(pkglog, &p, headerToo)
		tcheck(t, err, "match")
		if match != exp {
			t.Fatalf("words %q, not words %q: got match %v, expected %v", words, notWords, match, exp)
		}
	}

	test("some TEXT", []string{"text"}, nil, false, true)
	test("some text", []string{"TEXT", "some"}, nil, false, true)
	test("some text", []string{"text", "other"}, nil, false, false)
	test("some text", []string{"hello"}, nil, false, false)
	test("some text", []string{"hello"}, nil, true, true)
	test("some text", nil, []string{"other"}, false, true)
	test("some text", nil, []string{"text"}, false, false)
	test("some text", []string{"some"}, []string{"text"}, false, false)
	// The lower-case form of Ⱥ is longer.
	test("ȺȺȺ É", []string{"ⱥⱥⱥ é"}, nil, false, true)

	// Words on both sides of where the buffer of 8 KB ends.
	for i := 8*1024 - 10; i < 8*1024+2; i++ {
		body := strings.Repeat("x", i) + "Needle" + strings.Repeat("y", 10000)
		test(body, []string{"needle"}, nil, false, true)
		test(body, nil, []string{"needle"}, false, false)
	}
}
