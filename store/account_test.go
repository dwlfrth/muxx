package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"
	"github.com/mjl-/sconf"

	"github.com/dwlfrth/muxx/config"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
)

var ctxbg = context.Background()
var pkglog = mlog.New("store", nil)

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

func tcompare(t *testing.T, got, expect any) {
	t.Helper()
	if !reflect.DeepEqual(got, expect) {
		t.Fatalf("got:\n%#v\nexpected:\n%#v", got, expect)
	}
}

func TestJunkFlagsForMailboxMove(t *testing.T) {
	conf := config.Account{
		Introbox: "Introbox",
		AutomaticJunkFlags: config.AutomaticJunkFlags{
			Enabled: true,
		},
	}
	conf.JunkMailbox = regexp.MustCompile("^junk$")
	conf.NotJunkMailbox = regexp.MustCompile("^(inbox|archive)$")

	introbox := Mailbox{ID: 1, Name: "Introbox"}
	inbox := Mailbox{ID: 2, Name: "Inbox"}
	junkmb := Mailbox{ID: 3, Name: "Junk"}
	archive := Mailbox{ID: 4, Name: "Archive"}
	other := Mailbox{ID: 5, Name: "Other"}

	m := Message{MailboxOrigID: introbox.ID, MailboxDestinedID: inbox.ID}
	m.JunkFlagsForMailboxMove(introbox, inbox, conf)
	if m.MailboxOrigID != inbox.ID || m.MailboxDestinedID != 0 || m.Junk || !m.Notjunk {
		t.Fatalf("positive introbox move not recorded: %#v", m)
	}

	m = Message{MailboxOrigID: introbox.ID, MailboxDestinedID: inbox.ID}
	m.JunkFlagsForMailboxMove(introbox, junkmb, conf)
	if m.MailboxOrigID != inbox.ID || m.MailboxDestinedID != 0 || !m.Junk || m.Notjunk {
		t.Fatalf("negative introbox move not recorded: %#v", m)
	}

	m = Message{MailboxOrigID: introbox.ID, MailboxDestinedID: inbox.ID}
	m.JunkFlagsForMailboxMove(introbox, archive, conf)
	if m.MailboxOrigID != inbox.ID || m.MailboxDestinedID != 0 || m.Junk || !m.Notjunk {
		t.Fatalf("positive introbox move not recorded: %#v", m)
	}

	m = Message{MailboxOrigID: introbox.ID, MailboxDestinedID: inbox.ID}
	m.JunkFlagsForMailboxMove(introbox, other, conf)
	if m.MailboxOrigID != introbox.ID || m.MailboxDestinedID != inbox.ID || m.Junk || m.Notjunk {
		t.Fatalf("unrelated introbox move changed reputation destination: %#v", m)
	}
}

func TestMailbox(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()
	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()

	msgFile, err := CreateMessageTemp(log, "account-test")
	tcheck(t, err, "create temp message file")
	defer CloseRemoveTempFile(log, msgFile, "temp message file")
	msgWriter := message.NewWriter(msgFile)
	_, err = msgWriter.Write([]byte(" message"))
	tcheck(t, err, "write message")

	msgPrefix := []byte("From: <mjl@mox.example\r\nTo: <mjl@mox.example>\r\nCc: <mjl@mox.example>Subject: test\r\nMessage-Id: <m01@mox.example>\r\n\r\n")
	msgPrefixCatchall := []byte("Subject: catchall\r\n\r\n")
	m := Message{
		Received:  time.Now(),
		Size:      int64(len(msgPrefix)) + msgWriter.Size,
		MsgPrefix: msgPrefix,
	}
	msent := m
	m.ThreadMuted = true
	m.ThreadCollapsed = true
	var mbsent Mailbox
	mreject := m
	mconsumed := Message{
		Received:  m.Received,
		Size:      int64(len(msgPrefixCatchall)) + msgWriter.Size,
		MsgPrefix: msgPrefixCatchall,
	}
	acc.WithWLock(func() {
		conf, _ := acc.Conf()
		err := acc.DeliverDestination(log, conf.Destinations["mjl"], &m, msgFile)
		tcheck(t, err, "deliver without consume")

		err = acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			var err error
			mbsent, err = bstore.QueryTx[Mailbox](tx).FilterNonzero(Mailbox{Name: "Sent"}).Get()
			tcheck(t, err, "sent mailbox")
			msent.MailboxID = mbsent.ID
			msent.MailboxOrigID = mbsent.ID
			err = acc.MessageAdd(log, tx, &mbsent, &msent, msgFile, AddOpts{SkipSourceFileSync: true, SkipDirSync: true})
			tcheck(t, err, "deliver message")
			if !msent.ThreadMuted || !msent.ThreadCollapsed {
				t.Fatalf("thread muted & collapsed should have been copied from parent (duplicate message-id) m")
			}
			err = tx.Update(&mbsent)
			tcheck(t, err, "update mbsent")

			modseq, err := acc.NextModSeq(tx)
			tcheck(t, err, "get next modseq")
			mbrejects := Mailbox{Name: "Rejects", UIDValidity: 1, UIDNext: 1, ModSeq: modseq, CreateSeq: modseq, HaveCounts: true}
			err = tx.Insert(&mbrejects)
			tcheck(t, err, "insert rejects mailbox")
			mreject.MailboxID = mbrejects.ID
			mreject.MailboxOrigID = mbrejects.ID
			err = acc.MessageAdd(log, tx, &mbrejects, &mreject, msgFile, AddOpts{SkipSourceFileSync: true, SkipDirSync: true})
			tcheck(t, err, "deliver message")
			err = tx.Update(&mbrejects)
			tcheck(t, err, "update mbrejects")

			return nil
		})
		tcheck(t, err, "deliver as sent and rejects")

		err = acc.DeliverDestination(log, conf.Destinations["mjl"], &mconsumed, msgFile)
		tcheck(t, err, "deliver with consume")

		err = acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			m.Junk = true
			l := []Message{m}
			err = acc.RetrainMessages(ctxbg, log, tx, l)
			tcheck(t, err, "train as junk")
			m = l[0]
			return nil
		})
		tcheck(t, err, "train messages")
	})

	m.Junk = false
	m.Notjunk = true
	jf, _, err := acc.OpenJunkFilter(ctxbg, log)
	tcheck(t, err, "open junk filter")
	err = acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		return acc.RetrainMessage(ctxbg, log, tx, jf, &m)
	})
	tcheck(t, err, "retraining as non-junk")
	err = jf.Close()
	tcheck(t, err, "close junk filter")

	m.Notjunk = false
	err = acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		return acc.RetrainMessages(ctxbg, log, tx, []Message{m})
	})
	tcheck(t, err, "untraining non-junk")

	err = acc.SetPassword(log, "testtest")
	tcheck(t, err, "set password")

	key0, err := acc.Subjectpass("test@localhost")
	tcheck(t, err, "subjectpass")
	key1, err := acc.Subjectpass("test@localhost")
	tcheck(t, err, "subjectpass")
	if key0 != key1 {
		t.Fatalf("different keys for same address")
	}
	key2, err := acc.Subjectpass("test2@localhost")
	tcheck(t, err, "subjectpass")
	if key2 == key0 {
		t.Fatalf("same key for different address")
	}

	var modseq ModSeq
	acc.WithWLock(func() {
		var changes []Change

		err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			_, _, err := acc.MailboxEnsure(tx, "Testbox", true, SpecialUse{}, &modseq)
			return err
		})
		tcheck(t, err, "ensure mailbox exists")
		err = acc.DB.Read(ctxbg, func(tx *bstore.Tx) error {
			_, _, err := acc.MailboxEnsure(tx, "Testbox", true, SpecialUse{}, &modseq)
			return err
		})
		tcheck(t, err, "ensure mailbox exists")

		err = acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			_, _, err := acc.MailboxEnsure(tx, "Testbox2", false, SpecialUse{}, &modseq)
			tcheck(t, err, "create mailbox")

			exists, err := acc.MailboxExists(tx, "Testbox2")
			tcheck(t, err, "checking that mailbox exists")
			if !exists {
				t.Fatalf("mailbox does not exist")
			}

			exists, err = acc.MailboxExists(tx, "Testbox3")
			tcheck(t, err, "checking that mailbox does not exist")
			if exists {
				t.Fatalf("mailbox does exist")
			}

			xmb, err := acc.MailboxFind(tx, "Testbox3")
			tcheck(t, err, "finding non-existing mailbox")
			if xmb != nil {
				t.Fatalf("did find Testbox3: %v", xmb)
			}
			xmb, err = acc.MailboxFind(tx, "Testbox2")
			tcheck(t, err, "finding existing mailbox")
			if xmb == nil {
				t.Fatalf("did not find Testbox2")
			}

			nchanges, err := acc.SubscriptionEnsure(tx, "Testbox2")
			tcheck(t, err, "ensuring new subscription")
			if len(nchanges) == 0 {
				t.Fatalf("new subscription did not result in changes")
			}
			changes = append(changes, nchanges...)
			nchanges, err = acc.SubscriptionEnsure(tx, "Testbox2")
			tcheck(t, err, "ensuring already present subscription")
			if len(nchanges) != 0 {
				t.Fatalf("already present subscription resulted in changes")
			}

			// todo: check that messages are removed.
			mbRej, err := bstore.QueryTx[Mailbox](tx).FilterNonzero(Mailbox{Name: "Rejects"}).Get()
			tcheck(t, err, "get rejects mailbox")
			nchanges, hasSpace, err := acc.TidyRejectsMailbox(log, tx, &mbRej)
			tcheck(t, err, "tidy rejects mailbox")
			changes = append(changes, nchanges...)
			if !hasSpace {
				t.Fatalf("no space for more rejects")
			}

			return nil
		})
		tcheck(t, err, "write tx")

		BroadcastChanges(acc, changes)

		acc.RejectsRemove(log, "Rejects", "m01@mox.example")
	})

	// Run the auth tests twice for possible cache effects.
	for range 2 {
		_, _, _, err := OpenEmailAuth(log, "mjl@mox.example", "bogus", false, ProtocolIMAP)
		if err != ErrUnknownCredentials {
			t.Fatalf("got %v, expected ErrUnknownCredentials", err)
		}
	}

	for range 2 {
		acc2, _, _, err := OpenEmailAuth(log, "mjl@mox.example", "testtest", false, ProtocolIMAP)
		tcheck(t, err, "open for email with auth")
		err = acc2.Close()
		tcheck(t, err, "close account")
	}

	acc2, _, _, err := OpenEmailAuth(log, "other@mox.example", "testtest", false, ProtocolIMAP)
	tcheck(t, err, "open for email with auth")
	err = acc2.Close()
	tcheck(t, err, "close account")

	_, _, _, err = OpenEmailAuth(log, "bogus@mox.example", "testtest", false, ProtocolIMAP)
	if err != ErrUnknownCredentials {
		t.Fatalf("got %v, expected ErrUnknownCredentials", err)
	}

	_, _, _, err = OpenEmailAuth(log, "mjl@test.example", "testtest", false, ProtocolIMAP)
	if err != ErrUnknownCredentials {
		t.Fatalf("got %v, expected ErrUnknownCredentials", err)
	}
}

func TestMessageRuleset(t *testing.T) {
	log := mlog.New("store", nil)
	f, err := CreateMessageTemp(log, "msgruleset")
	tcheck(t, err, "creating temp msg file")
	defer CloseRemoveTempFile(log, f, "temp message file")

	msgBuf := []byte(strings.ReplaceAll(`List-ID:  <test.mox.example>

test
`, "\n", "\r\n"))

	const destConf = `
Rulesets:
	-
		HeadersRegexp:
			list-id: <test\.mox\.example>
		Mailbox: test
`
	var dest config.Destination
	err = sconf.Parse(strings.NewReader(destConf), &dest)
	tcheck(t, err, "parse config")
	// todo: should use regular config initialization functions for this.
	var hdrs [][2]*regexp.Regexp
	for k, v := range dest.Rulesets[0].HeadersRegexp {
		rk, err := regexp.Compile(k)
		tcheck(t, err, "compile key")
		rv, err := regexp.Compile(v)
		tcheck(t, err, "compile value")
		hdrs = append(hdrs, [...]*regexp.Regexp{rk, rv})
	}
	dest.Rulesets[0].HeadersRegexpCompiled = hdrs

	c := MessageRuleset(log, dest, &Message{}, msgBuf, f)
	if c == nil {
		t.Fatalf("expected ruleset match")
	}

	msg2Buf := []byte(strings.ReplaceAll(`From: <mjl@mox.example>

test
`, "\n", "\r\n"))
	c = MessageRuleset(log, dest, &Message{}, msg2Buf, f)
	if c != nil {
		t.Fatalf("expected no ruleset match")
	}

	// todo: test the SMTPMailFrom and VerifiedDomains rule.
}

// Check that opening an account forwards the Message.ID used for new additions if
// message files already exist in the file system.
func TestNextMessageID(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()

	// Ensure account exists.
	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	err = acc.Close()
	tcheck(t, err, "closing account")
	acc.WaitClosed()
	acc = nil

	// Create file on disk to occupy the first Message.ID that would otherwise be used for deliveries..
	msgData := []byte("a: b\r\n\r\ntest\r\n")
	msgDir := filepath.FromSlash("../testdata/store/data/accounts/mjl/msg")
	os.MkdirAll(filepath.Join(msgDir, "a"), 0700)
	msgPath := filepath.Join(msgDir, "a", "1")
	err = os.WriteFile(msgPath, msgData, 0700)
	tcheck(t, err, "write message file")

	msgPathBogus := filepath.Join(msgDir, "a", "bogus")
	err = os.WriteFile(msgPathBogus, []byte("test"), 0700)
	tcheck(t, err, "create message file")
	msgPathBadID := filepath.Join(msgDir, "a", "10000") // Out of range.
	err = os.WriteFile(msgPathBadID, []byte("test"), 0700)
	tcheck(t, err, "create message file")

	// Open account. This should increase the next message ID.
	acc, err = OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")

	// Deliver a message. It should get ID 2.
	mf, err := CreateMessageTemp(log, "account-test")
	tcheck(t, err, "creating temp message file")
	_, err = mf.Write(msgData)
	tcheck(t, err, "write file")
	defer CloseRemoveTempFile(log, mf, "temp message file")
	m := Message{
		Size: int64(len(msgData)),
	}
	err = acc.DeliverMailbox(log, "Inbox", "", &m, mf)
	tcheck(t, err, "deliver mailbox")
	if m.ID != 2 {
		t.Fatalf("got message id %d, expected 2", m.ID)
	}

	// Ensure account consistency check won't complain.
	err = os.Remove(msgPath)
	tcheck(t, err, "removing message path")
	err = os.Remove(msgPathBogus)
	tcheck(t, err, "removing message path")
	err = os.Remove(msgPathBadID)
	tcheck(t, err, "removing message path")

	err = acc.Close()
	tcheck(t, err, "closing account")
	acc.WaitClosed()

	// Try again, but also create next message directory, but no file.
	os.MkdirAll(filepath.Join(msgDir, "b"), 0700)
	os.MkdirAll(filepath.Join(msgDir, "d"), 0700) // Not used.

	// Open account again, increasing next message ID.
	acc, err = OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")

	// Deliver a message. It should get ID $msgFilesPerDir+1.
	mf, err = CreateMessageTemp(log, "account-test")
	tcheck(t, err, "creating temp message file")
	_, err = mf.Write(msgData)
	tcheck(t, err, "write file")
	defer CloseRemoveTempFile(log, mf, "temp message file")
	m = Message{
		Size: int64(len(msgData)),
	}
	err = acc.DeliverMailbox(log, "Inbox", "", &m, mf)
	tcheck(t, err, "deliver mailbox")
	if m.ID != msgFilesPerDir+1 {
		t.Fatalf("got message id %d, expected $msgFilesPerDir+1", m.ID)
	}

	err = acc.Close()
	tcheck(t, err, "closing account")
	acc.WaitClosed()
}

func TestRemove(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()

	// Note: we are not removing the account from the config file. Nothing currently
	// has a problem with that.

	// Ensure account exists.
	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")

	// Its count of failed logins is removed with it.
	loginAttemptWrite(LoginAttempt{AccountName: "mjl", Result: AuthBadPassword, log: log})
	err = AuthDB.Get(ctxbg, &LoginAttemptState{AccountName: "mjl"})
	tcheck(t, err, "get login attempt state")

	// Mark account removed. It will only be removed when we close the account.
	err = acc.Remove(context.Background())
	tcheck(t, err, "remove account")

	p := filepath.Join(mox.DataDirPath("accounts"), "mjl")
	_, err = os.Stat(p)
	tcheck(t, err, "stat account dir")

	err = acc.Close()
	tcheck(t, err, "closing account")
	acc.WaitClosed()
	acc = nil

	if _, err := os.Stat(p); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf(`got stat err %v for account directory, expected "does not exist"`, err)
	}
	if err := AuthDB.Get(ctxbg, &LoginAttemptState{AccountName: "mjl"}); err != bstore.ErrAbsent {
		t.Fatalf("got err %v for login attempt state of removed account, expected ErrAbsent", err)
	}

	// Recreate files and directories. We will reinitialize store/ without closing our
	// account reference. This will apply the account removal. We only drop our (now
	// broken) account reference when done.
	acc, err = OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		acc.Close() // Ignore errors.
		acc.WaitClosed()
		CheckConsistencyOnClose = true
	}()

	// Init below will remove the directory, we are no longer consistent.
	CheckConsistencyOnClose = false

	err = acc.Remove(context.Background())
	tcheck(t, err, "remove account")

	_, err = os.Stat(p)
	tcheck(t, err, "stat account dir")

	err = Close()
	tcheck(t, err, "close store")
	err = Init(ctxbg)
	tcheck(t, err, "init store")
	if _, err := os.Stat(p); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf(`got stat err %v for account directory, expected "does not exist"`, err)
	}
	exists, err := bstore.QueryDB[AccountRemove](ctxbg, AuthDB).Exists()
	tcheck(t, err, "checking for account removals")
	tcompare(t, exists, false)
}

// TestJunkFilterWords checks that a message's words are read without the junk
// filter's database, which other deliveries to the account wait for.
func TestJunkFilterWords(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	err := Init(ctxbg)
	tcheck(t, err, "init")
	defer func() {
		err := Close()
		tcheck(t, err, "close")
	}()
	defer Switchboard()()
	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()

	// Another delivery holds the database.
	jf, _, err := acc.OpenJunkFilter(ctxbg, log)
	tcheck(t, err, "open junk filter")
	defer jf.Close()

	msg := "Subject: hello\r\n\r\nquarterly meeting agenda\r\n"
	t0 := time.Now()
	words, err := acc.JunkFilterWords(log, strings.NewReader(msg), int64(len(msg)))
	tcheck(t, err, "junk filter words")
	// The account's filter uses pairs of words.
	if _, ok := words["quarterly meeting"]; !ok {
		t.Fatalf("words %v, expected quarterly meeting", words)
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("reading words took %v, waiting for the database", d)
	}
}

// An account that is open already must not be opened again for a disabled login.
func TestOpenAccountLoginDisabled(t *testing.T) {
	acc := openTestAccount(t)
	conf := mox.Conf.Dynamic.Accounts[acc.Name]
	orig := conf
	conf.LoginDisabled = "testing"
	mox.Conf.Dynamic.Accounts[acc.Name] = conf
	defer func() { mox.Conf.Dynamic.Accounts[acc.Name] = orig }()

	if xacc, err := OpenAccount(pkglog, acc.Name, true); !errors.Is(err, ErrLoginDisabled) {
		if err == nil {
			xacc.Close()
		}
		t.Fatalf("got error %v, expected ErrLoginDisabled", err)
	}
	xacc, err := OpenAccount(pkglog, acc.Name, false)
	tcheck(t, err, "open account without checking for disabled login")
	err = xacc.Close()
	tcheck(t, err, "close account")
}

// An account removed while an open waits for the lock must not be created again.
func TestOpenAccountRemoved(t *testing.T) {
	openTestAccount(t)
	const name = "gone"
	mox.Conf.Dynamic.Accounts[name] = config.Account{}
	defer delete(mox.Conf.Dynamic.Accounts, name)

	errc := make(chan error, 1)
	openAccounts.Lock()
	go func() {
		acc, err := OpenAccount(pkglog, name, false)
		if err == nil {
			acc.Close()
		}
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond) // For the goroutine to wait for the lock.
	func() {
		defer mox.Conf.DynamicLockUnlock()()
		delete(mox.Conf.Dynamic.Accounts, name)
	}()
	openAccounts.Unlock()
	if err := <-errc; !errors.Is(err, ErrAccountUnknown) {
		t.Fatalf("got error %v, expected ErrAccountUnknown", err)
	}
	if _, err := os.Stat(filepath.Join(mox.DataDirPath("accounts"), name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("directory of removed account: got %v, expected not to exist", err)
	}
}

// Several mailboxes can have the same missing parent.
func TestUpgradeMailboxParentID(t *testing.T) {
	acc := openTestAccount(t)
	err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		names := []string{"Lists/a", "Lists/b", "Lists/c/d"}
		for i, name := range names {
			mb := Mailbox{Name: name, UIDValidity: uint32(1000 + i), UIDNext: 1, ModSeq: 1, CreateSeq: 1, HaveCounts: true}
			err := tx.Insert(&mb)
			tcheck(t, err, "insert mailbox")
		}
		err := acc.upgradeMailboxParentID(tx)
		tcheck(t, err, "upgrade")

		mbs := map[string]Mailbox{}
		err = bstore.QueryTx[Mailbox](tx).ForEach(func(mb Mailbox) error {
			if _, ok := mbs[mb.Name]; ok {
				t.Fatalf("mailbox %q created twice", mb.Name)
			}
			mbs[mb.Name] = mb
			return nil
		})
		tcheck(t, err, "list mailboxes")
		for _, name := range append(names, "Lists/c") {
			if parent := mbs["Lists"]; name != "Lists/c/d" && (parent.ID == 0 || mbs[name].ParentID != parent.ID) {
				t.Fatalf("mailbox %q has parent id %d, expected %d", name, mbs[name].ParentID, parent.ID)
			}
		}
		if id := mbs["Lists/c/d"].ParentID; id == 0 || id != mbs["Lists/c"].ID {
			t.Fatalf("got parent id %d, expected %d", id, mbs["Lists/c"].ID)
		}
		return nil
	})
	tcheck(t, err, "transaction")
}

func TestInitialMailboxes(t *testing.T) {
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)

	test := func(defaults []string, initial config.InitialMailboxes, exp map[string]SpecialUse) {
		t.Helper()
		mox.Conf.Static.DefaultMailboxes, mox.Conf.Static.InitialMailboxes = defaults, initial
		db, err := bstore.Open(ctxbg, filepath.Join(t.TempDir(), "index.db"), nil, DBTypes...)
		tcheck(t, err, "open database")
		defer db.Close()
		err = initAccount(db)
		tcheck(t, err, "init account")
		got := map[string]SpecialUse{}
		err = bstore.QueryDB[Mailbox](ctxbg, db).ForEach(func(mb Mailbox) error {
			if err := db.Get(ctxbg, &Subscription{mb.Name}); err != nil || !mb.HaveCounts || mb.ParentID != 0 {
				t.Fatalf("mailbox %v, subscription error %v", mb, err)
			}
			got[mb.Name] = mb.SpecialUse
			return nil
		})
		tcheck(t, err, "list mailboxes")
		if !maps.Equal(got, exp) {
			t.Fatalf("got mailboxes %v, expected %v", got, exp)
		}
	}

	none, archive, junk := SpecialUse{}, SpecialUse{Archive: true}, SpecialUse{Junk: true}
	test(nil, config.InitialMailboxes{}, map[string]SpecialUse{"Inbox": none, "Sent": {Sent: true}, "Archive": archive, "Trash": {Trash: true}, "Drafts": {Draft: true}, "Junk": junk})
	test([]string{"INBOX", "Archive2", "Junk", "Other"}, config.InitialMailboxes{}, map[string]SpecialUse{"Inbox": none, "Archive2": archive, "Junk": junk, "Other": none})
	test(nil, config.InitialMailboxes{SpecialUse: config.SpecialUseMailboxes{Junk: "Spam"}, Regular: []string{"Other"}}, map[string]SpecialUse{"Inbox": none, "Spam": junk, "Other": none})
}

// A new mailbox takes the special-use role from the mailbox that had it. Its
// parents, created with it, don't get the role.
func TestMailboxCreateSpecialUse(t *testing.T) {
	acc := openTestAccount(t)
	err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		mb, changes, created, exists, err := acc.MailboxCreate(tx, "a/b/Junk2", SpecialUse{Junk: true})
		tcheck(t, err, "create mailbox")
		if exists || !mb.Junk || mb.Name != "a/b/Junk2" || !slices.Equal(created, []string{"a", "a/b", "a/b/Junk2"}) {
			t.Fatalf("got mailbox %v, created %v, exists %v", mb, created, exists)
		}
		var uses []string
		for _, c := range changes {
			if c, ok := c.(ChangeMailboxSpecialUse); ok {
				uses = append(uses, fmt.Sprintf("%s %v", c.MailboxName, c.SpecialUse.Junk))
			}
		}
		if !slices.Equal(uses, []string{"Junk false", "a/b/Junk2 true"}) {
			t.Fatalf("got special-use changes %v", uses)
		}
		_, _, _, exists, err = acc.MailboxCreate(tx, "a/b", SpecialUse{})
		if err == nil || !exists {
			t.Fatalf("creating existing mailbox: got exists %v, err %v", exists, err)
		}
		return nil
	})
	tcheck(t, err, "transaction")
}

// TestRecipientNames checks that recipients of sent messages are stored with their
// name, and that the upgrade sets it for older ones.
func TestRecipientNames(t *testing.T) {
	acc := openTestAccount(t)
	deliverTest(t, acc, "Sent", "From: <mjl@mox.example>\nTo: \"Alice  EXAMPLE\" <alice@remote.example>, <bob@remote.example>\n\ntest\n")
	check := func() {
		t.Helper()
		l, err := bstore.QueryDB[Recipient](ctxbg, acc.DB).SortAsc("Localpart").List()
		tcheck(t, err, "list recipients")
		tcompare(t, len(l), 2)
		tcompare(t, []string{l[0].Name, l[1].Name}, []string{"alice example", ""})
	}
	check()
	err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		if err := bstore.QueryTx[Recipient](tx).ForEach(func(r Recipient) error {
			r.Name = ""
			return tx.Update(&r)
		}); err != nil {
			return err
		}
		return acc.upgradeRecipientNames(tx)
	})
	tcheck(t, err, "upgrade")
	check()
}

// A message file left at an ID that is not in the database, by a transaction that
// was rolled back, does not make adding the next message fail with "file exists",
// and is not removed: the caller of that transaction may still do that.
func TestMessageAddStaleFile(t *testing.T) {
	log := mlog.New("store", nil)
	os.RemoveAll("../testdata/store/data")
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/store/mox.conf")
	mox.MustLoadConfig(true, false)
	defer Switchboard()()

	acc, err := OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err = acc.Close()
		tcheck(t, err, "closing account")
		acc.WaitClosed()
	}()

	msgData := []byte("a: b\r\n\r\ntest\r\n")
	mf, err := CreateMessageTemp(log, "account-test")
	tcheck(t, err, "creating temp message file")
	defer CloseRemoveTempFile(log, mf, "temp message file")
	_, err = mf.Write(msgData)
	tcheck(t, err, "write file")

	errRollback := errors.New("rollback")
	add := func(rollback bool) Message {
		t.Helper()
		m := Message{Size: int64(len(msgData))}
		acc.WithWLock(func() {
			err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
				mb, err := acc.MailboxFind(tx, "Inbox")
				tcheck(t, err, "find inbox")
				err = acc.MessageAdd(log, tx, mb, &m, mf, AddOpts{})
				tcheck(t, err, "add message")
				if rollback {
					return errRollback
				}
				return tx.Update(mb)
			})
			if !rollback || err != errRollback {
				tcheck(t, err, "transaction")
			}
		})
		return m
	}

	m0 := add(false)
	stale := acc.MessagePath(add(true).ID)
	m1 := add(false)
	tcompare(t, m1.ID, m0.ID+2)
	m2 := add(false)
	tcompare(t, m2.ID, m0.ID+3)
	tcompare(t, m2.ThreadID, m2.ID)

	// A move, which makes a file at a new ID for the expunged message, skips one too.
	stale2 := acc.MessagePath(add(true).ID)
	acc.WithWLock(func() {
		var changes []Change
		defer func() {
			BroadcastChanges(acc, changes) // For erasing the expunged message.
		}()
		err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			modseq, err := acc.NextModSeq(tx)
			tcheck(t, err, "modseq")
			mb, err := acc.MailboxFind(tx, "Trash")
			tcheck(t, err, "find trash")
			var newIDs []int64
			newIDs, changes, _, err = acc.MessageMove(ctxbg, log, tx, modseq, mb, false, []Message{m2})
			tcheck(t, err, "move message")
			tcompare(t, newIDs, []int64{m2.ID + 2})
			return tx.Update(mb)
		})
		tcheck(t, err, "transaction")
	})

	// Left in place, and removed here for the consistency check when closing.
	for _, p := range []string{stale, stale2} {
		err = os.Remove(p)
		tcheck(t, err, "removing stale message file")
	}
}
