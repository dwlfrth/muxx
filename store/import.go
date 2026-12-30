package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mjl-/bstore"

	"github.com/dwlfrth/muxx/junk"
	"github.com/dwlfrth/muxx/message"
	"github.com/dwlfrth/muxx/mlog"
)

// MsgSource is implemented by readers for mailbox file formats.
type MsgSource interface {
	// Return next message, or io.EOF when there are no more.
	Next() (*Message, *os.File, string, error)
	Close() error
}

// ErrImportMessageTooLarge is returned by MboxReader.Next for a message larger
// than its MaxMessageSize, after which the next call returns the next message,
// and by CopyImportMessage.
var ErrImportMessageTooLarge = errors.New("message too large")

// MboxReader reads messages from an mbox file, implementing MsgSource.
type MboxReader struct {
	// If > 0, messages larger are skipped with ErrImportMessageTooLarge, without
	// writing more than this to disk.
	MaxMessageSize int64

	log        mlog.Log
	createTemp func(log mlog.Log, pattern string) (*os.File, error)
	path       string
	line       int
	r          *bufio.Reader
	prevempty  bool
	nonfirst   bool
	eof        bool
	fromLine   string // "From "-line for this message.
	header     bool   // Now in header section.
	midline    bool   // Last read ended in the middle of a line longer than maxImportLine.
}

// maxImportLine is about the largest piece of a line read at once when importing
// messages. Longer lines, e.g. an attachment encoded without line breaks, are
// read in pieces: a compressed upload of under 1 MB can hold a line of GBs.
const maxImportLine = 1024 * 1024

// readImportLine reads a line like r.ReadBytes('\n'), but returns a line longer
// than about maxImportLine in pieces, of which only the last ends with '\n'.
func readImportLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		b, err := r.ReadSlice('\n')
		line = append(line, b...)
		if err != bufio.ErrBufferFull {
			return line, err
		}
		if len(line) >= maxImportLine {
			// Keep a CRLF together, importCRLF would otherwise add a second CR.
			if line[len(line)-1] == '\r' {
				if nl, _ := r.Peek(1); len(nl) == 1 && nl[0] == '\n' {
					r.ReadByte()
					line = append(line, '\n')
				}
			}
			return line, nil
		}
	}
}

// importCRLF returns a line from readImportLine ending in CRLF, as messages are
// stored, if it ends with a bare LF. A piece of a long line, or a last line
// without line ending, is returned as is.
func importCRLF(line []byte) []byte {
	if bytes.HasSuffix(line, []byte("\n")) && !bytes.HasSuffix(line, []byte("\r\n")) {
		return append(line[:len(line)-1], "\r\n"...)
	}
	return line
}

// CopyImportMessage copies a maildir message from r to w, changing bare \n into
// \r\n, and returns its size. A max above 0 refuses larger messages with
// ErrImportMessageTooLarge, before copying all of it.
func CopyImportMessage(w io.Writer, r io.Reader, max int64) (int64, error) {
	br := bufio.NewReader(r)
	bw := bufio.NewWriter(w)
	var size int64
	for {
		line, err := readImportLine(br)
		if err != nil && err != io.EOF {
			return size, fmt.Errorf("reading message: %v", err)
		}
		if len(line) > 0 {
			n, werr := bw.Write(importCRLF(line))
			size += int64(n)
			if werr != nil {
				return size, fmt.Errorf("writing message: %v", werr)
			}
			if max > 0 && size > max {
				return size, ErrImportMessageTooLarge
			}
		}
		if err == io.EOF {
			break
		}
	}
	if err := bw.Flush(); err != nil {
		return size, fmt.Errorf("writing message: %v", err)
	}
	return size, nil
}

// NewMboxReader initializes a MsgSource from which messages can be read.
func NewMboxReader(log mlog.Log, createTemp func(log mlog.Log, pattern string) (*os.File, error), filename string, r io.Reader) (*MboxReader, error) {
	return &MboxReader{
		log:        log,
		createTemp: createTemp,
		path:       filename,
		line:       1,
		r:          bufio.NewReader(r),
	}, nil
}

// Position returns "<filename>:<lineno>" for the current position.
func (mr *MboxReader) Position() string {
	return fmt.Sprintf("%s:%d", mr.path, mr.line)
}

// Next returns the next message read from the mbox file. The file is a temporary
// file and must be removed/consumed. The third return value is the position in the
// file.
func (mr *MboxReader) Next() (*Message, *os.File, string, error) {
	if mr.eof {
		return nil, nil, "", io.EOF
	}

	from := []byte("From ")

	if !mr.nonfirst {
		mr.header = true
		// First read, we're at the beginning of the file.
		line, err := readImportLine(mr.r)
		if err == io.EOF && len(line) == 0 {
			return nil, nil, "", io.EOF
		} else if err != nil && err != io.EOF {
			return nil, nil, mr.Position(), fmt.Errorf("reading from mbox: %v", err)
		}
		mr.line++
		mr.midline = !bytes.HasSuffix(line, []byte("\n"))

		if !bytes.HasPrefix(line, from) {
			return nil, nil, mr.Position(), fmt.Errorf(`first line does not start with "From "`)
		}
		mr.nonfirst = true
		mr.fromLine = strings.TrimSpace(string(line))
	}

	f, err := mr.createTemp(mr.log, "mboxreader")
	if err != nil {
		return nil, nil, mr.Position(), err
	}
	defer func() {
		if f != nil {
			CloseRemoveTempFile(mr.log, f, "message after mbox read error")
		}
	}()

	fromLine := mr.fromLine
	bf := bufio.NewWriter(f)
	var flags Flags
	keywords := map[string]bool{}
	var size int64
	write := func(line []byte) error {
		if mr.MaxMessageSize <= 0 || size+int64(len(line)) <= mr.MaxMessageSize {
			if _, err := bf.Write(line); err != nil {
				return fmt.Errorf("writing message to file: %v", err)
			}
		}
		size += int64(len(line))
		return nil
	}
	// An empty line is held until the next line: the one before the next message, or at
	// the end of the file, ends the message in the file and is not part of it, unless
	// it ends the message's header. ../rfc/4155:75
	var held, heldHeaderEnd bool
	// Lines of a header that holds flags are not part of the message either: an export
	// adds them.
	var skipping bool
	for {
		line, err := readImportLine(mr.r)
		if err != nil && err != io.EOF {
			return nil, nil, mr.Position(), fmt.Errorf("reading from mbox: %v", err)
		}
		if len(line) > 0 {
			// Only a piece of a line that starts a line can be a header or "From " line.
			start := !mr.midline
			mr.midline = !bytes.HasSuffix(line, []byte("\n"))
			if start {
				mr.line++
			}
			// We store data with crlf, adjust any imported messages with bare newlines. ../rfc/4155:354
			line = importCRLF(line)

			// Next mail message starts at bare From word. ../rfc/4155:71
			if start && mr.prevempty && bytes.HasPrefix(line, from) {
				mr.fromLine = strings.TrimSpace(string(line))
				mr.header = true
				break
			}
			if held {
				held = false
				if err := write([]byte("\r\n")); err != nil {
					return nil, nil, mr.Position(), err
				}
			}

			// Also the next lines of a folded header, and the next pieces of a long line.
			if start {
				skipping = mr.header && (mboxHeaderFlags(line, &flags, keywords) || skipping && (line[0] == ' ' || line[0] == '\t'))
			}
			empty := start && bytes.Equal(line, []byte("\r\n"))
			if empty {
				held, heldHeaderEnd = true, mr.header
				mr.header = false
			}
			// ../rfc/4155:119
			if start && bytes.HasPrefix(line, []byte(">")) && bytes.HasPrefix(bytes.TrimLeft(line, ">"), []byte("From ")) {
				line = line[1:]
			}
			if !skipping && !empty {
				if err := write(line); err != nil {
					return nil, nil, mr.Position(), err
				}
			}
			mr.prevempty = empty
		}
		if err == io.EOF {
			mr.eof = true
			break
		}
	}
	if held && heldHeaderEnd {
		if err := write([]byte("\r\n")); err != nil {
			return nil, nil, mr.Position(), err
		}
	}
	if err := bf.Flush(); err != nil {
		return nil, nil, mr.Position(), fmt.Errorf("flush: %v", err)
	}
	if mr.MaxMessageSize > 0 && size > mr.MaxMessageSize {
		return nil, nil, mr.Position(), fmt.Errorf("%w: %d bytes, more than %d", ErrImportMessageTooLarge, size, mr.MaxMessageSize)
	}

	m := &Message{Received: mboxReceived(fromLine), Flags: flags, Keywords: slices.Sorted(maps.Keys(keywords)), Size: size}

	// Prevent cleanup by defer.
	mf := f
	f = nil

	return m, mf, mr.Position(), nil
}

// mboxReceived returns the time from the "From "-line of a message in an mbox file,
// zero if absent.
func mboxReceived(fromLine string) time.Time {
	t := strings.SplitN(fromLine, " ", 3)
	if len(t) != 3 {
		return time.Time{}
	}
	for _, layout := range []string{time.ANSIC, time.UnixDate, time.RubyDate} {
		if tm, err := time.Parse(layout, t[2]); err == nil {
			return tm
		}
	}
	return time.Time{}
}

// mboxHeaderFlags sets the flags and keywords that programs writing mbox files
// store in message headers, and returns whether line is such a header.
// See https://doc.dovecot.org/admin_manual/mailbox_formats/mbox/
func mboxHeaderFlags(line []byte, flags *Flags, keywords map[string]bool) bool {
	k, v, _ := strings.Cut(string(line), ":")
	switch k {
	default:
		return false
	case "Status":
		flags.Seen = flags.Seen || strings.Contains(v, "R")
	case "X-Status":
		flags.Answered = flags.Answered || strings.Contains(v, "A")
		flags.Flagged = flags.Flagged || strings.Contains(v, "F")
		flags.Draft = flags.Draft || strings.Contains(v, "T")
		flags.Deleted = flags.Deleted || strings.Contains(v, "D")
	case "X-Keywords":
		for word := range strings.SplitSeq(v, ",") {
			ImportKeyword(flags, keywords, strings.ToLower(strings.TrimSpace(word)))
		}
	}
	return true
}

// ImportKeyword sets the flag for a lower-case word from a mailbox file, or adds it
// to keywords if it is another valid keyword. Invalid keywords are ignored.
func ImportKeyword(flags *Flags, keywords map[string]bool, word string) {
	switch word {
	case "forwarded", "$forwarded":
		flags.Forwarded = true
	case "junk", "$junk":
		flags.Junk = true
	case "notjunk", "$notjunk", "nonjunk", "$nonjunk":
		flags.Notjunk = true
	case "phishing", "$phishing":
		flags.Phishing = true
	case "mdnsent", "$mdnsent":
		flags.MDNSent = true
	default:
		if err := CheckKeyword(word); err == nil {
			keywords[word] = true
		}
	}
}

// ParseMaildirFlags returns the flags in the name of a file in a maildir, and the
// letters a-z for its keywords, by their position in the dovecot-keywords file.
// See https://cr.yp.to/proto/maildir.html.
func ParseMaildirFlags(filename string) (flags Flags, keywords string) {
	_, info, _ := strings.Cut(filename, ":2,")
	for _, c := range info {
		switch c {
		case 'R':
			flags.Answered = true
		case 'S':
			flags.Seen = true
		case 'T':
			flags.Deleted = true
		case 'D':
			flags.Draft = true
		case 'F':
			flags.Flagged = true
		default:
			// Includes P for passed, which doesn't map to a common IMAP flag.
			if c >= 'a' && c <= 'z' {
				keywords += string(c)
			}
		}
	}
	return flags, keywords
}

// Close is currently a no op, for interface MsgSource.
func (mr *MboxReader) Close() error {
	return nil
}

// we make a slice of files, for cur & new, for sorting by time, so we import
// messages in a natural order, with most recent messages latest.
type maildirFile struct {
	Name string
	Time time.Time
}

type MaildirReader struct {
	log                    mlog.Log
	createTemp             func(log mlog.Log, pattern string) (*os.File, error)
	dirNameCur, dirNameNew string
	rootCur, rootNew       *os.Root // For opening files. Closed when Close is called.
	filesCur, filesNew     []maildirFile
	dovecotFlags           []string // Lower-case flags/keywords.
}

// NewMaildirReader opens the "cur" and "new" files in dir, and returns a MsgSource
// to read messages from.
func NewMaildirReader(log mlog.Log, createTemp func(log mlog.Log, pattern string) (*os.File, error), dir string) (*MaildirReader, error) {
	pathCur := filepath.Join(dir, "cur")
	pathNew := filepath.Join(dir, "new")

	var rootCur, rootNew *os.Root

	defer func() {
		if rootCur != nil {
			err := rootCur.Close()
			log.Check(err, "closing root for cur dir")
		}
		if rootNew != nil {
			err := rootNew.Close()
			log.Check(err, "closing root for new dir")
		}
	}()

	var err error
	rootCur, err = os.OpenRoot(pathCur)
	if err != nil {
		return nil, fmt.Errorf("open 'cur' path: %w", err)
	}
	rootNew, err = os.OpenRoot(pathNew)
	if err != nil {
		return nil, fmt.Errorf("open 'new' path: %w", err)
	}

	filesCur, err := maildirRead(log, pathCur)
	if err != nil {
		return nil, fmt.Errorf("reading 'cur' directory: %w", err)
	}
	filesNew, err := maildirRead(log, pathNew)
	if err != nil {
		return nil, fmt.Errorf("reading 'new' directory: %w", err)
	}

	mr := &MaildirReader{
		log:        log,
		createTemp: createTemp,
		dirNameCur: pathCur,
		dirNameNew: pathNew,
		rootCur:    rootCur,
		rootNew:    rootNew,
		filesCur:   filesCur,
		filesNew:   filesNew,
	}

	// Best-effort parsing of dovecot keywords.
	kf, err := os.Open(filepath.Join(dir, "dovecot-keywords"))
	if err == nil {
		mr.dovecotFlags, err = ParseDovecotKeywordsFlags(kf, log)
		log.Check(err, "parsing dovecot keywords file")
		err = kf.Close()
		log.Check(err, "closing dovecot-keywords file")
	}

	// Prevent cleanup, no more chance of error.
	rootCur = nil
	rootNew = nil

	return mr, nil
}

func maildirRead(log mlog.Log, p string) ([]maildirFile, error) {
	dir, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() {
		err := dir.Close()
		log.Check(err, "closing maildir dir")
	}()

	var files []maildirFile
	for {
		ents, err := dir.ReadDir(100)
		for _, e := range ents {
			f := maildirFile{
				Name: e.Name(),
				Time: messageTime(e),
			}
			files = append(files, f)
		}
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("read dir: %w", err)
		}
	}

	slices.SortFunc(files, func(a, b maildirFile) int { return a.Time.Compare(b.Time) })
	return files, nil
}

// Take received time from filename, falling back to mtime for maildirs
// reconstructed some other sources of message files.
func messageTime(f os.DirEntry) time.Time {
	t, ok := MaildirReceived(f.Name())
	if !ok || strings.Count(f.Name(), ".") < 2 {
		t = time.Time{}
		if fi, err := f.Info(); err == nil {
			t = fi.ModTime()
		}
	}
	return t
}

// MaildirReceived returns the time in the name of a maildir message file, the
// seconds before its first dot. Not a time in the future: some programs write
// milliseconds, a year past 9999, which cannot be written as JSON.
func MaildirReceived(name string) (time.Time, bool) {
	s, _, _ := strings.Cut(name, ".")
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 || v > time.Now().Unix() {
		return time.Time{}, false
	}
	return time.Unix(v, 0), true
}

func (mr *MaildirReader) Next() (*Message, *os.File, string, error) {
	var file maildirFile
	var root *os.Root
	var dirName string
	if len(mr.filesCur) > 0 {
		file = mr.filesCur[0]
		mr.filesCur = mr.filesCur[1:]
		root = mr.rootCur
		dirName = mr.dirNameCur
	} else if len(mr.filesNew) > 0 {
		file = mr.filesNew[0]
		mr.filesNew = mr.filesNew[1:]
		root = mr.rootNew
		dirName = mr.dirNameNew
	} else {
		return nil, nil, "", io.EOF
	}

	p := filepath.Join(dirName, file.Name)
	sf, err := root.Open(file.Name)
	if err != nil {
		return nil, nil, p, fmt.Errorf("open message in maildir: %s", err)
	}
	defer func() {
		err := sf.Close()
		mr.log.Check(err, "closing message file")
	}()
	f, err := mr.createTemp(mr.log, "maildirreader")
	if err != nil {
		return nil, nil, p, err
	}
	defer func() {
		if f != nil {
			CloseRemoveTempFile(mr.log, f, "maildir temp message file")
		}
	}()

	size, err := CopyImportMessage(f, sf, 0)
	if err != nil {
		return nil, nil, p, err
	}

	flags, letters := ParseMaildirFlags(file.Name)
	keywords := map[string]bool{}
	for _, c := range letters {
		if index := int(c - 'a'); index < len(mr.dovecotFlags) {
			ImportKeyword(&flags, keywords, mr.dovecotFlags[index])
		}
	}

	m := &Message{Received: file.Time, Flags: flags, Keywords: slices.Sorted(maps.Keys(keywords)), Size: size}

	// Prevent cleanup by defer.
	mf := f
	f = nil

	return m, mf, p, nil
}

// Close closes the opened directories.
func (mr *MaildirReader) Close() error {
	var err0, err1 error
	if mr.rootCur != nil {
		err0 = mr.rootCur.Close()
	}
	if mr.rootNew != nil {
		err1 = mr.rootNew.Close()
	}
	return errors.Join(err0, err1)
}

// ParseDovecotKeywordsFlags attempts to parse a dovecot-keywords file. It only
// returns valid flags/keywords, as lower-case. If an error is encountered and
// returned, any keywords that were found are still returned. The returned list has
// both system/well-known flags and custom keywords.
func ParseDovecotKeywordsFlags(r io.Reader, log mlog.Log) ([]string, error) {
	/*
		If the dovecot-keywords file is present, we parse its additional flags, see
		https://doc.dovecot.org/admin_manual/mailbox_formats/maildir/

		0 Old
		1 Junk
		2 NonJunk
		3 $Forwarded
		4 $Junk
	*/
	keywords := make([]string, 26)
	end := 0
	scanner := bufio.NewScanner(r)
	var errs []string
	// A file has at most 26 useful lines: stop after a few bad ones, it can come from
	// an uploaded archive.
	for len(errs) < 10 && scanner.Scan() {
		s := scanner.Text()
		t := strings.SplitN(s, " ", 2)
		if len(t) != 2 {
			errs = append(errs, fmt.Sprintf("unexpected dovecot keyword line: %q", s))
			continue
		}
		v, err := strconv.ParseInt(t[0], 10, 32)
		if err != nil {
			errs = append(errs, fmt.Sprintf("unexpected dovecot keyword index: %q", s))
			continue
		}
		if v < 0 || v >= int64(len(keywords)) {
			errs = append(errs, fmt.Sprintf("dovecot keyword index too big: %q", s))
			continue
		}
		index := int(v)
		if keywords[index] != "" {
			errs = append(errs, fmt.Sprintf("duplicate dovecot keyword: %q", s))
			continue
		}
		kw := strings.ToLower(t[1])
		if !systemWellKnownFlags[kw] {
			if err := CheckKeyword(kw); err != nil {
				errs = append(errs, fmt.Sprintf("invalid keyword %q", kw))
				continue
			}
		}
		keywords[index] = kw
		if index >= end {
			end = index + 1
		}
	}
	if err := scanner.Err(); err != nil {
		errs = append(errs, fmt.Sprintf("reading dovecot keywords file: %v", err))
	}
	var err error
	if len(errs) > 0 {
		err = errors.New(strings.Join(errs, "; "))
	}
	return keywords[:end], err
}

// ImportMessageAdd adds a message to a mailbox as part of an import: it is parsed,
// gets a received time if it has none and flags for the mailbox, and is trained if
// jf is not nil. The caller checks the quota, and when all messages have been added,
// assigns threads, updates the disk usage and syncs the directories of the messages.
//
// Problem is a failure to parse the message or to train the junk filter with it,
// the message has been added.
func (a *Account) ImportMessageAdd(ctx context.Context, log mlog.Log, tx *bstore.Tx, jf *junk.Filter, mb *Mailbox, m *Message, f *os.File, modseq ModSeq) (problem, rerr error) {
	conf, _ := a.Conf()

	p, err := message.EnsurePart(log.Logger, false, f, m.Size)
	if err != nil {
		problem = fmt.Errorf("parsing message: %w", err)
	}
	m.ParsedBuf, err = json.Marshal(p)
	if err != nil {
		return problem, fmt.Errorf("marshal parsed message structure: %w", err)
	}

	// Set fields needed for future threading. By doing it now, MessageAdd won't
	// have to parse the Part again.
	p.SetReaderAt(FileMsgReader(m.MsgPrefix, f))
	m.PrepareThreading(log, &p)

	if m.Received.IsZero() {
		if p.Envelope != nil && !p.Envelope.Date.IsZero() {
			m.Received = p.Envelope.Date
		} else {
			m.Received = time.Now()
		}
	}

	// We set the flags that MessageAdd would set now and train ourselves: it would
	// open the junk filter and write it back to disk for each message.
	m.JunkFlagsForMailbox(*mb, conf)
	if jf != nil && m.NeedsTraining() {
		if err := m.ImportTrain(ctx, jf, p); err != nil {
			problem = errors.Join(problem, err)
		}
	}

	m.MailboxID = mb.ID
	m.MailboxOrigID = mb.ID
	m.CreateSeq = modseq
	m.ModSeq = modseq

	// todo: possibly set dmarcdomain to the domain of the from address? at least for non-spams that have been seen. otherwise user would start without any reputations. the assumption would be that the user has accepted email and deemed it legit, coming from the indicated sender.
	opts := AddOpts{
		SkipDirSync:         true,
		SkipTraining:        true,
		SkipThreads:         true,
		SkipUpdateDiskUsage: true,
		SkipCheckQuota:      true,
		SkipPreview:         true, // Done on-demand when messages are requested. Saves time.
	}
	if err := a.MessageAdd(log, tx, mb, m, f, opts); err != nil {
		return problem, fmt.Errorf("delivering message: %w", err)
	}
	return problem, nil
}

// ImportTrain trains an open junk filter with a message, by its junk flag.
func (m *Message) ImportTrain(ctx context.Context, jf *junk.Filter, p message.Part) error {
	words, err := jf.ParseMessage(p)
	if err != nil {
		return fmt.Errorf("parsing message for updating junk filter: %w", err)
	}
	if err := jf.Train(ctx, !m.Junk, words); err != nil {
		return fmt.Errorf("training junk filter: %w", err)
	}
	m.TrainedJunk = &m.Junk
	return nil
}
