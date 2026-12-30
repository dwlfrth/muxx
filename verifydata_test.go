package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/dmarcdb"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/mtastsdb"
	"github.com/dwlfrth/muxx/queue"
	"github.com/dwlfrth/muxx/store"
	"github.com/dwlfrth/muxx/tlsrptdb"
)

// A message that is expunged but not yet erased, because a session has not seen
// its removal, still has its file and is still in the account's total size.
// Verifydata reported both, and its -fix moved the file away. It ends the test
// binary with "errors were found" when it does.
func TestVerifydataPendingErase(t *testing.T) {
	os.RemoveAll("testdata/ctl/data")
	mox.ConfigStaticPath = filepath.FromSlash("testdata/ctl/config/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("testdata/ctl/config/domains.conf")
	if errs := mox.LoadConfig(ctxbg, pkglog, true, false); len(errs) > 0 {
		t.Fatalf("loading mox config: %v", errs)
	}
	tcheck(t, store.Init(ctxbg), "store init")
	stopSwitchboard := store.Switchboard()
	tcheck(t, queue.Init(), "queue init")
	tcheck(t, dmarcdb.Init(), "dmarcdb init")
	tcheck(t, mtastsdb.Init(false), "mtastsdb init")
	tcheck(t, tlsrptdb.Init(), "tlsrptdb init")
	err := os.WriteFile("testdata/ctl/data/receivedid.key", make([]byte, 16), 0600)
	tcheck(t, err, "writing receivedid.key")

	acc, err := store.OpenAccount(pkglog, "mjl", false)
	tcheck(t, err, "open account")

	content := []byte("Subject: hi\r\n\r\nbody\r\n")
	msgf, err := store.CreateMessageTemp(pkglog, "verifydata")
	tcheck(t, err, "create temp file")
	defer store.CloseRemoveTempFile(pkglog, msgf, "temp message file")
	_, err = msgf.Write(content)
	tcheck(t, err, "write message file")
	var msgs [2]store.Message
	acc.WithWLock(func() {
		for i := range msgs {
			msgs[i].Size = int64(len(content))
			err := acc.DeliverMailbox(pkglog, "Inbox", "", &msgs[i], msgf)
			tcheck(t, err, "deliver message")
		}

		// Without telling the sessions: the message is erased when all have seen the
		// removal, or the account is opened again.
		err := acc.DB.Write(ctxbg, func(tx *bstore.Tx) error {
			mb, err := acc.MailboxFind(tx, "Inbox")
			tcheck(t, err, "find inbox")
			modseq, err := acc.NextModSeq(tx)
			tcheck(t, err, "next modseq")
			_, _, err = acc.MessageRemove(pkglog, tx, modseq, mb, store.RemoveOpts{}, msgs[0])
			tcheck(t, err, "remove message")
			return tx.Update(mb)
		})
		tcheck(t, err, "remove message")
	})
	if _, err := os.Stat(acc.MessagePath(msgs[0].ID)); err != nil {
		t.Fatalf("file of expunged message that is not erased yet: %v", err)
	}

	// As a server that stopped. Closing the account reports the record that is left.
	if err := acc.Close(); err == nil {
		t.Fatalf("closing account: no error for message still to erase")
	}
	acc.WaitClosed()
	stopSwitchboard()
	queue.Shutdown()
	tcheck(t, tlsrptdb.Close(), "tlsrptdb close")
	tcheck(t, mtastsdb.Close(), "mtastsdb close")
	tcheck(t, dmarcdb.Close(), "dmarcdb close")
	tcheck(t, store.Close(), "store close")

	xcmd := cmd{
		flag:     flag.NewFlagSet("", flag.ExitOnError),
		flagArgs: []string{filepath.FromSlash("testdata/ctl/data")},
	}
	cmdVerifydata(&xcmd)
}
