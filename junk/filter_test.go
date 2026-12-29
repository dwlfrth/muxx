package junk

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/dwlfrth/muxx/mlog"
)

var ctxbg = context.Background()

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

func TestFilter(t *testing.T) {
	log := mlog.New("junk", nil)
	params := Params{
		Onegrams:    true,
		Twograms:    true,
		Threegrams:  false,
		MaxPower:    0.1,
		TopWords:    10,
		IgnoreWords: 0.1,
		RareWords:   1,
	}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "filter.db")
	bloomPath := filepath.Join(dir, "filter.bloom")
	f, err := NewFilter(ctxbg, log, params, dbPath, bloomPath)
	tcheck(t, err, "new filter")
	err = f.Close()
	tcheck(t, err, "close filter")

	f, err = OpenFilter(ctxbg, log, params, dbPath, bloomPath, true)
	tcheck(t, err, "open filter")

	hamdir := filepath.Join(dir, "ham")
	spamdir := filepath.Join(dir, "spam")
	write := func(dir, text string) (names []string) {
		tcheck(t, os.Mkdir(dir, 0700), "mkdir")
		for i := range 3 {
			name := fmt.Sprintf("%d.eml", i)
			msg := "Subject: message\r\nContent-Type: text/plain\r\n\r\n" + text + "\r\n"
			tcheck(t, os.WriteFile(filepath.Join(dir, name), []byte(msg), 0600), "write message")
			names = append(names, name)
		}
		return names
	}
	hamfiles := write(hamdir, "lunch with the family tomorrow at noon, bring the garden photos please")
	spamfiles := write(spamdir, "cheap pills casino winner claim your prize money now without prescription")

	err = f.TrainDirs(hamdir, "", spamdir, hamfiles, nil, spamfiles)
	tcheck(t, err, "train dirs")
	if f.hams != 3 || f.spams != 3 {
		t.Fatalf("trained %d ham and %d spam messages, expected 3 and 3", f.hams, f.spams)
	}

	result, err := f.ClassifyMessagePath(ctxbg, filepath.Join(hamdir, hamfiles[0]))
	tcheck(t, err, "classify ham message")
	if result.Probability > 0.1 {
		t.Fatalf("trained ham file has prob %v, expected <= 0.1", result.Probability)
	}

	result, err = f.ClassifyMessagePath(ctxbg, filepath.Join(spamdir, spamfiles[0]))
	tcheck(t, err, "classify spam message")
	if result.Probability < 0.9 {
		t.Fatalf("trained spam file has prob %v, expected > 0.9", result.Probability)
	}

	err = f.Close()
	tcheck(t, err, "close filter")

	// Start again with empty filter. We'll train a few messages and check they are
	// classified as ham/spam. Then we untrain to see they are no longer classified.
	os.Remove(dbPath)
	os.Remove(bloomPath)
	f, err = NewFilter(ctxbg, log, params, dbPath, bloomPath)
	tcheck(t, err, "open filter")

	hamf, err := os.Open(filepath.Join(hamdir, hamfiles[0]))
	tcheck(t, err, "open hamfile")
	defer hamf.Close()
	hamstat, err := hamf.Stat()
	tcheck(t, err, "stat hamfile")
	hamsize := hamstat.Size()

	spamf, err := os.Open(filepath.Join(spamdir, spamfiles[0]))
	tcheck(t, err, "open spamfile")
	defer spamf.Close()
	spamstat, err := spamf.Stat()
	tcheck(t, err, "stat spamfile")
	spamsize := spamstat.Size()

	// Train each message twice, to prevent single occurrences from being ignored.
	err = f.TrainMessage(ctxbg, hamf, hamsize, true)
	tcheck(t, err, "train ham message")
	_, err = hamf.Seek(0, 0)
	tcheck(t, err, "seek ham message")
	err = f.TrainMessage(ctxbg, hamf, hamsize, true)
	tcheck(t, err, "train ham message")

	err = f.TrainMessage(ctxbg, spamf, spamsize, false)
	tcheck(t, err, "train spam message")
	_, err = spamf.Seek(0, 0)
	tcheck(t, err, "seek spam message")
	err = f.TrainMessage(ctxbg, spamf, spamsize, false)
	tcheck(t, err, "train spam message")

	if !f.modified {
		t.Fatalf("filter not modified after training")
	}
	if !f.bloom.Modified() {
		t.Fatalf("bloom filter not modified after training")
	}

	err = f.Save()
	tcheck(t, err, "save filter")
	if f.modified || f.bloom.Modified() {
		t.Fatalf("filter or bloom filter still modified after save")
	}

	// Classify and verify.
	_, err = hamf.Seek(0, 0)
	tcheck(t, err, "seek ham message")
	result, err = f.ClassifyMessageReader(ctxbg, hamf, hamsize)
	tcheck(t, err, "classify ham")
	if result.Probability > 0.1 {
		t.Fatalf("got prob %v, expected <= 0.1", result.Probability)
	}

	_, err = spamf.Seek(0, 0)
	tcheck(t, err, "seek spam message")
	result, err = f.ClassifyMessageReader(ctxbg, spamf, spamsize)
	tcheck(t, err, "classify spam")
	if result.Probability < 0.9 {
		t.Fatalf("got prob %v, expected >= 0.9", result.Probability)
	}

	// Untrain ham & spam.
	_, err = hamf.Seek(0, 0)
	tcheck(t, err, "seek ham message")
	err = f.UntrainMessage(ctxbg, hamf, hamsize, true)
	tcheck(t, err, "untrain ham message")
	_, err = hamf.Seek(0, 0)
	tcheck(t, err, "seek ham message")
	err = f.UntrainMessage(ctxbg, hamf, hamsize, true)
	tcheck(t, err, "untrain ham message")

	_, err = spamf.Seek(0, 0)
	tcheck(t, err, "seek spam message")
	err = f.UntrainMessage(ctxbg, spamf, spamsize, false)
	tcheck(t, err, "untrain spam message")
	_, err = spamf.Seek(0, 0)
	tcheck(t, err, "seek spam message")
	err = f.UntrainMessage(ctxbg, spamf, spamsize, false)
	tcheck(t, err, "untrain spam message")

	if !f.modified {
		t.Fatalf("filter not modified after untraining")
	}

	// Classify again, should be unknown.
	_, err = hamf.Seek(0, 0)
	tcheck(t, err, "seek ham message")
	result, err = f.ClassifyMessageReader(ctxbg, hamf, hamsize)
	tcheck(t, err, "classify ham")
	if math.Abs(result.Probability-0.5) > 0.1 {
		t.Fatalf("got prob %v, expected 0.5 +-0.1", result.Probability)
	}

	_, err = spamf.Seek(0, 0)
	tcheck(t, err, "seek spam message")
	result, err = f.ClassifyMessageReader(ctxbg, spamf, spamsize)
	tcheck(t, err, "classify spam")
	if math.Abs(result.Probability-0.5) > 0.1 {
		t.Fatalf("got prob %v, expected 0.5 +-0.1", result.Probability)
	}

	err = f.Close()
	tcheck(t, err, "close filter")
}

// Undoing the training of one message leaves the words of another as they were.
func TestUntrainFirst(t *testing.T) {
	dir := t.TempDir()
	f, err := NewFilter(ctxbg, mlog.New("junk", nil), Params{Onegrams: true}, filepath.Join(dir, "f.db"), filepath.Join(dir, "f.bloom"))
	tcheck(t, err, "new filter")
	defer f.Close()
	words := map[string]struct{}{"invoice": {}}
	tcheck(t, f.Train(ctxbg, true, words), "train first message")
	tcheck(t, f.Train(ctxbg, true, words), "train second message")
	tcheck(t, f.Untrain(ctxbg, true, words), "untrain first message")
	if w := f.cache["invoice"]; w.Ham != 1 {
		t.Fatalf("word has count %d after untraining one of two messages, expected 1", w.Ham)
	}
}
