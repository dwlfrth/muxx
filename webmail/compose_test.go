package webmail

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
)

// tstart starts a fresh account mjl, with a queue that does not deliver, and returns
// a context for API calls.
func tstart(t *testing.T) (api Webmail, ctx context.Context, acc *store.Account) {
	t.Helper()
	mox.LimitersInit()
	os.RemoveAll("../testdata/webmail/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webmail/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webmail/domains.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	stop := store.Switchboard()
	err = queue.Init()
	tcheck(t, err, "queue init")
	log := mlog.New("webmail", nil)
	acc, err = store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	t.Cleanup(func() {
		acc.Close()
		acc.WaitClosed()
		queue.Shutdown()
		stop()
		err := store.Close()
		tcheck(t, err, "store close")
	})
	token, _, err := store.SessionAdd(ctxbg, log, "mjl", "mjl@mox.example", false, time.Now())
	tcheck(t, err, "add session")
	api = Webmail{maxMessageSize: 1024 * 1024, cookiePath: "/webmail/"}
	reqInfo := requestInfo{log, "mjl@mox.example", acc, token, httptest.NewRecorder(), &http.Request{RemoteAddr: "127.0.0.1:1234"}}
	return api, context.WithValue(ctxbg, requestInfoCtxKey, reqInfo), acc
}

// traw delivers a message as is to a mailbox.
func traw(t *testing.T, acc *store.Account, mailbox, msg string) (m store.Message) {
	t.Helper()
	msg = strings.ReplaceAll(msg, "\n", "\r\n")
	acc.WithWLock(func() {
		f, err := store.CreateMessageTemp(pkglog, "webmail-test")
		tcheck(t, err, "create temp message")
		defer store.CloseRemoveTempFile(pkglog, f, "test message")
		_, err = f.Write([]byte(msg))
		tcheck(t, err, "write message")
		m = store.Message{Size: int64(len(msg))}
		err = acc.DeliverMailbox(pkglog, mailbox, "", &m, f)
		tcheck(t, err, "deliver")
	})
	return m
}

func tmailbox(t *testing.T, acc *store.Account, name string) store.Mailbox {
	t.Helper()
	mb, err := bstore.QueryDB[store.Mailbox](ctxbg, acc.DB).FilterEqual("Expunged", false).FilterEqual("Name", name).Get()
	tcheck(t, err, "get mailbox")
	return mb
}

// tevents opens an event stream with an initial request.
func tevents(t *testing.T, api Webmail, ctx context.Context, req Request) (EventStart, eventReader) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(Handler(1024*1024, "/webmail/", false, "")))
	t.Cleanup(server.Close)
	buf, err := json.Marshal(req)
	tcheck(t, err, "marshal request")
	resp, err := http.Get(server.URL + "/events?singleUseToken=" + api.Token(ctx) + "&request=" + url.QueryEscape(string(buf)))
	tcheck(t, err, "get events")
	t.Cleanup(func() { resp.Body.Close() })
	tcompare(t, resp.StatusCode, http.StatusOK)
	evr := eventReader{t, bufio.NewReader(resp.Body), resp.Body}
	var start EventStart
	evr.Get("start", &start)
	return start, evr
}

// tviewIDs reads the messages of a view until its end, returning their IDs.
func tviewIDs(t *testing.T, evr eventReader) (ids []int64) {
	t.Helper()
	for {
		var vm EventViewMsgs
		evr.Get("viewMsgs", &vm)
		for _, mil := range vm.MessageItems {
			ids = append(ids, mil[0].Message.ID)
		}
		if vm.ViewEnd {
			slices.Sort(ids)
			return ids
		}
	}
}

// TestViewChangesRequest checks changes are sent for the last request of a stream:
// its threading, and not failing for messages already removed again or after a
// canceled request.
func TestViewChangesRequest(t *testing.T) {
	api, ctx, acc := tstart(t)
	inbox := tmailbox(t, acc, "Inbox")
	traw(t, acc, "Archive", "From: <a@other.example>\nMessage-Id: <parent@other.example>\nSubject: test\n\nhi\n")

	start, evr := tevents(t, api, ctx, Request{Page: Page{Count: 10}, Query: Query{Threading: ThreadOff}})
	tviewIDs(t, evr)
	api.Request(ctx, Request{ID: 1, SSEID: start.SSEID, ViewID: 1, Page: Page{Count: 10}, Query: Query{Threading: ThreadOn, Filter: Filter{MailboxID: inbox.ID}}})
	tviewIDs(t, evr)

	// Added and removed before the stream looked at it: this ended the stream with an
	// error.
	store.BroadcastChanges(acc, []store.Change{store.ChangeAddUID{MailboxID: inbox.ID, UID: 999, ModSeq: 1}})
	time.Sleep(100 * time.Millisecond)

	// The new message comes with the thread it is in, as the current request asks. The
	// first request's threading was used.
	const reply = "From: <a@other.example>\nMessage-Id: <reply@other.example>\nReferences: <parent@other.example>\nSubject: Re: test\n\nhi\n"
	traw(t, acc, "Inbox", reply)
	tadded := func(evr eventReader, n int) {
		t.Helper()
		var vc struct {
			ViewID  int64
			Changes [][2]json.RawMessage
		}
		evr.Get("viewChanges", &vc)
		tcompare(t, string(vc.Changes[0][0]), `"ChangeMsgAdd"`)
		var add ChangeMsgAdd
		err := json.Unmarshal(vc.Changes[0][1], &add)
		tcheck(t, err, "parsing change")
		tcompare(t, len(add.MessageItems), n)
	}
	tadded(evr, 2)

	// After canceling, a new message crashed the stream.
	start, evr = tevents(t, api, ctx, Request{Page: Page{Count: 10}, Query: Query{Threading: ThreadOn}})
	tviewIDs(t, evr)
	api.Request(ctx, Request{ID: 1, SSEID: start.SSEID, ViewID: 1, Cancel: true})
	time.Sleep(100 * time.Millisecond)
	traw(t, acc, "Inbox", "From: <a@other.example>\nSubject: other\n\nhi\n")
	tadded(evr, 1)
}

// TestRequestOrder checks that a request that arrives after a newer one does not
// replace it: the client ignores its results, and showed an empty list.
func TestRequestOrder(t *testing.T) {
	api, ctx, acc := tstart(t)
	traw(t, acc, "Inbox", "From: <a@other.example>\nSubject: test\n\nhi\n")
	start, evr := tevents(t, api, ctx, Request{ID: 1, ViewID: 1, Page: Page{Count: 10}})
	tviewIDs(t, evr)
	request := func(id int64) {
		api.Request(ctx, Request{ID: id, SSEID: start.SSEID, ViewID: id, Page: Page{Count: 10}})
	}
	check := func(id int64) {
		t.Helper()
		var vm EventViewMsgs
		evr.Get("viewMsgs", &vm)
		tcompare(t, vm.RequestID, id)
		tcompare(t, len(vm.MessageItems), 1)
	}
	request(3)
	check(3)
	request(2)
	time.Sleep(100 * time.Millisecond) // Results of 2 would be sent now.
	request(4)
	check(4)
}

// TestRequestEnded checks that a request for a stream that ended does not wait
// without end.
func TestRequestEnded(t *testing.T) {
	api, ctx, _ := tstart(t)
	s := sseRegister("mjl")
	defer s.unregister()
	api.Request(ctx, Request{SSEID: s.ID, Cancel: true}) // Fills buffer.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tneedError(t, func() { api.Request(ctx, Request{SSEID: s.ID, Cancel: true}) })
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("request still waiting after its context ended")
	}
}

func tpart(headers, body string) string {
	return "--x\n" + headers + "\n\n" + body + "\n"
}

// TestAttachments checks which parts are attachments, their names, and finding
// messages by attachment type.
func TestAttachments(t *testing.T) {
	api, ctx, acc := tstart(t)
	mixed := func(parts ...string) string {
		return "From: <a@other.example>\nSubject: test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n" + strings.Join(parts, "") + "--x--\n"
	}
	text := tpart("Content-Type: text/plain", "hi")
	none := traw(t, acc, "Inbox", mixed(text))
	unknown := traw(t, acc, "Inbox", mixed(text, tpart("Content-Type: application/octet-stream\nContent-Disposition: attachment; filename=a.bin", "x")))
	targz := traw(t, acc, "Inbox", mixed(text, tpart("Content-Type: application/octet-stream\nContent-Disposition: attachment; filename=A.TAR.GZ", "x")))
	attached := traw(t, acc, "Inbox", mixed(text,
		tpart("Content-Type: text/html\nContent-Disposition: attachment; filename=report.html", "<p>x</p>"),
		tpart("Content-Type: text/plain\nContent-Disposition: attachment; filename=log.txt", "x"),
	))
	names := traw(t, acc, "Inbox", mixed(text,
		tpart("Content-Type: application/pdf; name=invoice.pdf\nContent-Disposition: attachment; filename=invoice.exe", "x"),
		tpart("Content-Type: application/octet-stream\nContent-Disposition: attachment; filename=\"..\\\\..\\\\evil.bin\"", "x"),
		tpart("Content-Type: image/png\nContent-Disposition: attachment; filename=\"..\"", "x"),
	))
	badheader := traw(t, acc, "Inbox", "From: <a@other.example>\nX-Test: yes\nnot a header\n\nhi\n")

	untyped := traw(t, acc, "Inbox", "From: <a@other.example>\n\nhello\n")

	start, evr := tevents(t, api, ctx, Request{Page: Page{Count: 10}})
	tviewIDs(t, evr)
	var viewID int64
	search := func(f Filter, exp ...int64) {
		t.Helper()
		viewID++
		f.MailboxID = tmailbox(t, acc, "Inbox").ID
		api.Request(ctx, Request{ID: 1, SSEID: start.SSEID, ViewID: viewID, Page: Page{Count: 10}, Query: Query{Filter: f}})
		tcompare(t, tviewIDs(t, evr), exp)
	}
	// Attachments of unknown type were none, .tar.gz was not an archive, and text
	// parts were not looked at.
	search(Filter{Attachments: AttachmentNone}, none.ID, untyped.ID)
	search(Filter{Attachments: AttachmentAny}, unknown.ID, targz.ID, attached.ID, names.ID, badheader.ID) // The last is stored as a single unparsed part.
	search(Filter{Attachments: AttachmentArchive}, targz.ID)
	// A message with malformed headers made each search by header fail.
	search(Filter{Headers: [][2]string{{"MIME-Version", ""}}}, none.ID, unknown.ID, targz.ID, attached.ID, names.ID)
	search(Filter{Words: []string{"hi"}}, none.ID, unknown.ID, targz.ID, attached.ID, names.ID)

	filenames := func(id int64) (l []string) {
		for _, a := range api.MessageItem(ctx, id).Attachments {
			l = append(l, a.Filename)
		}
		return l
	}
	// An attached HTML file was not listed, and shown as the message.
	tcompare(t, filenames(attached.ID), []string{"report.html", "log.txt"})
	pm := api.ParsedMessage(ctx, attached.ID)
	tcompare(t, pm.HasHTML, false)
	tcompare(t, len(pm.Texts), 1)
	// The name shown was from the content-type, the name saved from the disposition.
	tcompare(t, filenames(names.ID)[0], "invoice.exe")

	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		reqInfo := ctx.Value(requestInfoCtxKey).(requestInfo)
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "webmailsession", Value: string(reqInfo.SessionToken) + " mjl"})
		w := httptest.NewRecorder()
		handle(nil, false, "", w, r)
		return w
	}
	itoa := func(id int64) string { return strconv.FormatInt(id, 10) }
	tcompare(t, get("/msg/"+itoa(attached.ID)+"/html").Code, http.StatusBadRequest)
	tcompare(t, get("/msg/"+itoa(names.ID)+"/download/0.1").Header().Get("Content-Disposition"), "attachment; filename=invoice.exe")
	tcompare(t, get("/msg/"+itoa(untyped.ID)+"/view/0").Header().Get("Content-Type"), "text/plain")

	// No names for outside the directory being extracted to.
	buf := get("/msg/" + itoa(names.ID) + "/attachments.zip").Body.Bytes()
	zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	tcheck(t, err, "reading zip")
	var l []string
	for _, f := range zr.File {
		l = append(l, f.Name)
	}
	tcompare(t, l, []string{"invoice.exe", ".._.._evil.bin", "attachment-3.png"})

	// Gone is not a server error.
	api.MessageDelete(ctx, []int64{none.ID})
	tcompare(t, get("/msg/"+itoa(none.ID)+"/raw").Code, http.StatusNotFound)
}

// TestSubmitErrors checks that sending fails before the message is in the queue, or not
// at all: errors after it was sent made users send it again.
func TestSubmitErrors(t *testing.T) {
	api, ctx, acc := tstart(t)
	orig := traw(t, acc, "Inbox", "From: <a@other.example>\nMessage-Id: <orig@other.example>\nSubject: test\n\nhi\n")

	queued := func() int {
		t.Helper()
		l, err := queue.List(ctxbg, queue.Filter{}, queue.Sort{})
		tcheck(t, err, "list queue")
		return len(l)
	}
	sent := func() int {
		t.Helper()
		n, err := bstore.QueryDB[store.Message](ctxbg, acc.DB).FilterEqual("Expunged", false).FilterNonzero(store.Message{MailboxID: tmailbox(t, acc, "Sent").ID}).Count()
		tcheck(t, err, "count sent")
		return n
	}
	msg := SubmitMessage{From: "mjl@mox.example", To: []string{"a@other.example"}, Subject: "test", TextBody: "hi"}

	// Draft already removed, e.g. in another window.
	draft := api.MessageCompose(ctx, ComposeMessage{From: msg.From, Subject: "test"}, tmailbox(t, acc, "Drafts").ID)
	api.MessageDelete(ctx, []int64{draft})
	m := msg
	m.DraftMessageID = draft
	api.MessageSubmit(ctx, m)
	tcompare(t, []int{queued(), sent()}, []int{1, 1})

	// Archiving without archive mailbox.
	archive := tmailbox(t, acc, "Archive")
	api.MailboxSetSpecialUse(ctx, store.Mailbox{ID: archive.ID})
	m = msg
	m.ResponseMessageID, m.ArchiveThread, m.ArchiveReferenceMailboxID = orig.ID, true, orig.MailboxID
	tneedError(t, func() { api.MessageSubmit(ctx, m) })
	tcompare(t, []int{queued(), sent()}, []int{1, 1})
	api.MailboxSetSpecialUse(ctx, store.Mailbox{ID: archive.ID, SpecialUse: store.SpecialUse{Archive: true}})
	api.MessageSubmit(ctx, m)
	tcompare(t, []int{queued(), sent()}, []int{2, 2})
	tcompare(t, api.MessageItem(ctx, orig.ID).Message.MailboxID, archive.ID)
	tcompare(t, api.MessageItem(ctx, orig.ID).Message.Answered, true)
	// Replying from the archive mailbox: nothing to move.
	m.ArchiveReferenceMailboxID = archive.ID
	api.MessageSubmit(ctx, m)
	tcompare(t, []int{queued(), sent()}, []int{3, 3})
	// A reply reopened from Drafts has no reference mailbox: only the mailbox of the
	// message replied to, not the replies in Sent.
	api.MessageMove(ctx, []int64{orig.ID}, tmailbox(t, acc, "Inbox").ID, false)
	m.ArchiveReferenceMailboxID = 0
	api.MessageSubmit(ctx, m)
	tcompare(t, []int{queued(), sent()}, []int{4, 4})
	tcompare(t, api.MessageItem(ctx, orig.ID).Message.MailboxID, archive.ID)

	// Over quota.
	mox.Conf.Static.QuotaMessageSize = 1
	defer func() { mox.Conf.Static.QuotaMessageSize = 0 }()
	tneedError(t, func() { api.MessageSubmit(ctx, msg) })
	tcompare(t, []int{queued(), sent()}, []int{4, 4})
	mox.Conf.Static.QuotaMessageSize = 0

	// Unknown or expunged mailbox is the user's error, and DEL is a control character.
	tneedError(t, func() { api.MessageCompose(ctx, ComposeMessage{From: msg.From}, 999) })
	m = msg
	m.Subject = "a\x7fb"
	tneedError(t, func() { api.MessageSubmit(ctx, m) })
}

// TestSubmitHeaders checks headers made from data of others: message-ids of the message
// replied to, and content-types of attachments.
func TestSubmitHeaders(t *testing.T) {
	api, ctx, acc := tstart(t)
	var refs strings.Builder
	for i := range 150 {
		refs.WriteString("\n <" + strings.Repeat("r", i+1) + "@other.example>")
	}
	orig := traw(t, acc, "Inbox", "From: <a@other.example>\nMessage-Id: <orig@other.example>\nReferences: bogus <a\x01b@other.example> <"+strings.Repeat("l", 2000)+"@other.example>"+refs.String()+"\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n"+
		tpart("Content-Type: text/plain", "hi")+tpart("Content-Type: text/html; charset=utf-8\nContent-Disposition: attachment; filename=a.html", "x")+"--x--\n")

	api.MessageSubmit(ctx, SubmitMessage{
		From:               "mjl@mox.example",
		To:                 []string{"a@other.example"},
		Bcc:                []string{"b@other.example"},
		TextBody:           "hi",
		ResponseMessageID:  orig.ID,
		Attachments:        []File{{Filename: "a.txt", DataURI: "data:text/plain;charset=utf-8;base64,aGk="}, {Filename: "b", DataURI: "data:bad type;base64,aGk="}},
		ForwardAttachments: ForwardAttachments{MessageID: orig.ID, Paths: [][]int{{1}}},
	})
	sm, err := bstore.QueryDB[store.Message](ctxbg, acc.DB).FilterNonzero(store.Message{MailboxID: tmailbox(t, acc, "Sent").ID}).Get()
	tcheck(t, err, "get sent message")
	msgr := acc.MessageReader(sm)
	defer msgr.Close()
	buf, err := io.ReadAll(msgr)
	tcheck(t, err, "read sent message")
	msgr.Reset()
	for line := range strings.SplitSeq(string(buf), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("line of %d bytes in message", len(line))
		}
	}
	tcompare(t, strings.HasPrefix(string(buf), "Bcc: <b@other.example>\r\n"), true)
	p, err := sm.LoadPart(msgr)
	tcheck(t, err, "load part")
	h, err := p.Header()
	tcheck(t, err, "parsing header")
	tcompare(t, h.Get("In-Reply-To"), "<orig@other.example>")
	l := strings.Fields(h.Get("References"))
	tcompare(t, len(l), 100)
	tcompare(t, l[99], "<orig@other.example>")
	tcompare(t, strings.Contains(h.Get("References"), "\x01"), false)
	var types []string
	for _, sp := range p.Parts {
		types = append(types, strings.ToLower(sp.MediaType+"/"+sp.MediaSubType+" "+sp.ContentTypeParams["charset"]))
	}
	tcompare(t, types, []string{"text/plain us-ascii", "text/plain utf-8", "application/octet-stream ", "text/html utf-8"})
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (r *deadlineRecorder) SetWriteDeadline(tm time.Time) error {
	r.deadlines = append(r.deadlines, tm)
	return nil
}

// TestEventWriteDeadline checks that writing an event has a deadline, a client that
// does not read held the connection forever, and that an idle stream has none.
func TestEventWriteDeadline(t *testing.T) {
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	ew := &eventWriter{out: httpFlusher{nopFlusher{w}, w}, rc: http.NewResponseController(w)}
	err := ew.write("start", 1)
	tcheck(t, err, "write event")
	err = ew.write("", nil)
	tcheck(t, err, "write keepalive")
	tcompare(t, w.Body.String(), "event: start\ndata: 1\n\n: keepalive\n\n")
	tcompare(t, len(w.deadlines), 4)
	for i, d := range w.deadlines {
		tcompare(t, d.IsZero(), i%2 == 1)
	}
}

// TestSettingsSave checks that saved settings are kept, always as the one record.
func TestSettingsSave(t *testing.T) {
	api, ctx, acc := tstart(t)

	exp := store.Settings{ID: 1, Signature: "-- \nmjl", Quoting: store.Bottom, ShowHTML: true, ShowHeaders: []string{"User-Agent"}}
	saved := exp
	saved.ID = 2 // Ignored.
	api.SettingsSave(ctx, saved)
	got, err := bstore.QueryDB[store.Settings](ctxbg, acc.DB).List()
	tcheck(t, err, "get settings")
	tcompare(t, got, []store.Settings{exp})

	tcompare(t, api.DecodeMIMEWords(ctx, "=?utf-8?q?caf=C3=A9?= x"), "café x")
	tneedError(t, func() { api.DecodeMIMEWords(ctx, "=?unknown-charset?q?a?=") })
}

// TestFindCID checks where the part for a cid: URL in an HTML part is looked for:
// first near the HTML part, then in the whole message.
func TestFindCID(t *testing.T) {
	id := func(s string) *string { return &s }
	related := message.Part{Parts: []message.Part{{MediaType: "TEXT"}, {MediaType: "NEAR", ContentID: id("<a@x>")}}}
	mixed := message.Part{Parts: []message.Part{
		{MediaType: "FAR", ContentID: id("<a@x>")},
		related,
		{Parts: []message.Part{{MediaType: "DEEP", ContentID: id("<b@x>")}}},
	}}
	parents := []*message.Part{&mixed, &mixed.Parts[1]}
	html := &mixed.Parts[1].Parts[0]
	for cid, exp := range map[string]string{"<a@x>": "NEAR", "<A@X>": "NEAR", "<b@x>": "DEEP", "<c@x>": ""} {
		var got string
		if p := findCID(html, parents, cid); p != nil {
			got = p.MediaType
		}
		tcompare(t, got, exp)
	}
}
