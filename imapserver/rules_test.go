package imapserver

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Rules of the protocol, checked with the literal text of the responses.
func TestProtocolRules(t *testing.T) {
	tc := start(t, false)
	defer tc.close()
	tc.login("mjl@mox.example", password0)

	br := bufio.NewReader(tc.conn)
	ntag := 0
	// Execute a command, and check its response: each of exps must be in the response,
	// or must not be if it starts with "!".
	check := func(cmd string, exps ...string) {
		t.Helper()
		ntag++
		tag := fmt.Sprintf("p%d", ntag)
		writeErr := make(chan error, 1)
		go func() {
			_, err := tc.conn.Write([]byte(tag + " " + cmd + "\r\n"))
			writeErr <- err
		}()
		tc.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		var resp strings.Builder
		for {
			line, err := br.ReadString('\n')
			tcheck(t, err, "read response")
			resp.WriteString(line)
			if strings.HasPrefix(line, tag+" ") {
				break
			}
		}
		tcheck(t, <-writeErr, "write command")
		for _, exp := range exps {
			s, not := strings.CutPrefix(exp, "!")
			if strings.Contains(resp.String(), strings.ReplaceAll(s, "TAG", tag)) == not {
				t.Fatalf("command %q: expected %q in response %q", cmd, exp, resp.String())
			}
		}
	}
	lit := func(s string) string {
		s = strings.ReplaceAll(s, "\n", "\r\n")
		return fmt.Sprintf("{%d+}\r\n%s", len(s), s)
	}

	const encodedMsg = `From: =?utf-8?q?Andr=C3=A9?= <"a b"@example.org>
Subject: =?utf-8?q?caf=C3=A9?= au
 lait
Content-Type: multipart/mixed; boundary=x

--x

hi
--x
Content-Type: application/octet-stream
Content-Disposition: attachment; filename*=utf-8''caf%C3%A9.pdf
Content-Transfer-Encoding: base64

AAEC
--x
Content-Type: image/png
Content-Disposition: inline
Content-Transfer-Encoding: base64

AAEC
--x--
`
	check("append inbox "+lit(encodedMsg), "TAG OK")
	check("append inbox "+lit("From: <a@example.org>\n\nhi\n"), "TAG OK")

	// No flags can be changed. ../rfc/9051:1897 ../rfc/3501:1884
	check("examine inbox", "* OK [PERMANENTFLAGS ()]")
	check("select inbox", `[PERMANENTFLAGS (\Seen `)

	// Without UTF-8 enabled, clients get non-ASCII text encoded. ../rfc/3501:905
	// The localpart has no quotes. ../rfc/3501:4545
	check("fetch 1 envelope", `"=?utf-8?q?caf=C3=A9_au_lait?=" (("=?utf-8?q?Andr=C3=A9?=" NIL "a b" "example.org"))`)
	// Defaults for content-type and content-transfer-encoding, ../rfc/2045:735
	// ../rfc/2045:790, and disposition without parameters, ../rfc/9051:5989.
	check("fetch 1 bodystructure", `("TEXT" "PLAIN" ("CHARSET" "US-ASCII") NIL NIL "7BIT" 2 `, `("attachment" ("filename*" "utf-8''caf%C3%A9.pdf"))`, `("inline" NIL)`)
	check("fetch 2 body", `BODY ("TEXT" "PLAIN" ("CHARSET" "US-ASCII") NIL NIL "7BIT" 4 1)`)
	// With NUL byte, a literal8 is required. ../rfc/9051:5900
	check("fetch 1 binary.peek[2]", "BINARY[2] ~{3}\r\n\x00\x01\x02)")
	check("fetch 1 binary.peek[1]", "BINARY[1] {2}\r\nhi)")
	check("fetch 1 body.peek[3.mime]", "base64\r\n\r\n)")

	// Encoded header text is searched decoded. ../rfc/3501:2767
	for _, s := range []string{"subject " + lit("CAFé au lait"), "header subject " + lit("café"), "from " + lit("andré"), "text " + lit("café au lait"), "not text zzz text " + lit("andré")} {
		check("search charset utf-8 "+s, "* SEARCH 1\r\n")
	}
	check("search charset utf-8 not text "+lit("café"), "* SEARCH 2\r\n")
	// Sequence numbers that don't exist don't match.
	check("search 100", "* SEARCH\r\n")
	check("search 100:*", "* SEARCH 2\r\n")
	check("search 1:100", "* SEARCH 1 2\r\n")
	check(`search since "1-Jan-2020`, "TAG BAD")

	check("create Archive", "TAG NO [ALREADYEXISTS]")

	// UIDs that don't exist are not an error, nor is an empty search result.
	// ../rfc/9051:4770
	check("uid copy 100 Archive", "TAG OK", "!COPYUID")
	check("uid move 100 Archive", "TAG OK", "!COPYUID")
	check("copy 100 Archive", "TAG BAD")

	// Parent of subscription that doesn't exist. ../rfc/3501:2394 ../rfc/9051:3001
	check("subscribe nonexist/sub", "TAG OK")
	check(`lsub "" "%"`, `* LSUB (\NoSelect) "/" nonexist`+"\r\n", "!nonexist/sub")
	check(`list (subscribed recursivematch) "" "%"`, `* LIST (\NonExistent) "/" nonexist (CHILDINFO ("SUBSCRIBED"))`)
	check(`list "" "%"`, "!nonexist")

	check(`create "Caf&AOk-"`, "TAG OK")
	check(`getquotaroot "Caf&AOk-"`, `* QUOTAROOT Caf&AOk- ""`)

	// "Work-old" sorts between "Work" and "Work/a".
	check("create Work/a/b", "TAG OK")
	check("create Work-old", "TAG OK")
	check("create Inbox/a", "TAG OK")
	check("create Inbox-old", "TAG OK")
	for _, mb := range []string{"Work/a", "Work/a/b", "Work-old", "Inbox/a", "Inbox-old"} {
		check("append "+mb+" "+lit("From: <a@example.org>\n\nhi\n"), "TAG OK")
	}
	check("esearch in (subtree Work) return (all) all", "MAILBOX Work/a ", "MAILBOX Work/a/b ", "!Work-old")
	check("esearch in (subtree-one Work) return (all) all", "MAILBOX Work/a ", "!Work/a/b", "!Work-old")
	check("esearch in (inboxes) return (all) all", "MAILBOX Inbox/a ", "!Inbox-old")

	// ../rfc/9208:394
	check("status inbox (deleted-storage)", "(DELETED-STORAGE 0)")
	check(`store 1 +flags (\Deleted)`, "TAG OK")
	check("status inbox (deleted-storage)", "(DELETED-STORAGE 1)")

	// Values can be regular literals too. ../rfc/5464:776
	check(`setmetadata "" (/private/comment {1+}`+"\r\nx)", "TAG OK")
	check(`getmetadata "" /private/comment`, `* METADATA "" (/private/comment ~{1}`+"\r\nx)")

	// ../rfc/6154:158
	check(`list (special-use) "" "*" return (special-use)`, `* LIST (\Trash) "/" Trash`, "!Inbox", "!nonexist")

	// A single UID is not sent as range, ../rfc/4315:162. APPENDUID also when replacing
	// in another mailbox, ../rfc/8508:401.
	check("uid move 2 Junk", "COPYUID", " 2 1] moved")
	check("uid replace 1 Junk "+lit("From: <a@example.org>\n\nhi\n"), "* OK [APPENDUID ", " 2] replacement", "* 1 EXPUNGE", "!EXISTS")
	check("append inbox "+lit(encodedMsg), "TAG OK")

	// ../rfc/6855:165
	check("list \"\" \"\xff\"", "TAG BAD")

	// With UTF-8 enabled, text is not encoded.
	check("enable utf8=accept", "TAG OK")
	check("fetch 1 (envelope bodystructure)", `"café au lait"`, `"André"`, `"filename" "café.pdf"`)
}
