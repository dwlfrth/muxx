package message

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func TestThreadSubject(t *testing.T) {
	check := func(s, expBase string, expResp bool) {
		t.Helper()

		base, isResp := ThreadSubject(s, false)
		if base != expBase || isResp != expResp {
			t.Fatalf("got base %q, resp %v, expected %q %v for subject %q", base, isResp, expBase, expResp, s)
		}
	}

	check("test", "test", false)
	check(" a  b\tc\r\n d\t", "a b c d", false)
	check("test (fwd) (fwd) ", "test", true)
	check("re: test", "test", true)
	check("fw: test", "test", true)
	check("fwd: test", "test", true)
	check("fwd [tag] Test", "fwd [tag] test", false)
	check("[list] re: a b c\t", "a b c", true)
	check("[list] fw: a b c", "a b c", true)
	check("[tag1][tag2] [tag3]\t re: a b c", "a b c", true)
	check("[tag1][tag2] [tag3]\t re: a \u0000b c", "", true)
	check("[list] fw:[tag] a b c", "a b c", true)
	check("[list] re: [list] fwd: a b c\t", "a b c", true)
	check("[fwd: a b c]", "a b c", true)
	check("[fwd: [fwd: a b c]]", "a b c", true)
	check("[fwd: [list] re: a b c]", "a b c", true)
	check("[nonlist]", "[nonlist]", false)
	check("fwd [list]:", "", true)
}

// The step that removes leading "[...]" removes them all at once since
// 2026-12-30. The results are those of the code before, kept below.
func TestThreadSubjectUnchanged(t *testing.T) {
	tokens := []string{"[x]", "[]", "[", "]", "re", "fw", "fwd", ":", "re:", "fw:", "fwd:", "(fwd)", "[fwd:", " ", "\t", "word", "\x00"}
	check := func(s string) {
		t.Helper()
		for _, allowNull := range []bool{false, true} {
			base, isResp := ThreadSubject(s, allowNull)
			expBase, expResp := threadSubjectOld(s, allowNull)
			if base != expBase || isResp != expResp {
				t.Fatalf("subject %q, allowNull %v: got base %q, resp %v, expected %q %v", s, allowNull, base, isResp, expBase, expResp)
			}
		}
	}
	// All subjects of up to 3 tokens.
	var all func(s string, n int)
	all = func(s string, n int) {
		check(s)
		if n == 0 {
			return
		}
		for _, tok := range tokens {
			all(s+tok, n-1)
		}
	}
	all("", 3)
	// Longer ones, the same each run.
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 50 * 1000 {
		var sb strings.Builder
		for range 5 + rnd.IntN(20) {
			sb.WriteString(tokens[rnd.IntN(len(tokens))])
		}
		check(sb.String())
	}
}

// A subject of only "[]" took time quadratic in their number: 10.8 s for 40,000,
// during a delivery, with the account locked.
func TestThreadSubjectManyBlobs(t *testing.T) {
	t0 := time.Now()
	for _, tail := range []string{"", "x", " x", "re: x", "re"} {
		s := strings.Repeat("[]", 100*1000) + tail
		ThreadSubject(s, false)
		ThreadSubject("[fwd: "+s+"]", false)
	}
	// Long: 1.7 seconds was seen under the race detector; a minute before the fix.
	if d := time.Since(t0); d > 10*time.Second {
		t.Fatalf("subjects of 100,000 blobs took %v", d)
	}
}

// threadSubjectOld is ThreadSubject from before 2026-12-30.
func threadSubjectOld(subject string, allowNull bool) (threadSubject string, isResponse bool) {
	subject = strings.ToLower(subject)

	//, Step 1.
	var sb strings.Builder
	space := false
	for _, c := range subject {
		if c == '\r' {
			continue
		} else if c == ' ' || c == '\n' || c == '\t' {
			if !space {
				sb.WriteByte(' ')
				space = true
			}
		} else {
			sb.WriteRune(c)
			space = false
		}
	}
	s := sb.String()

	//, removing mailing list tag "[...]" and reply/forward "re"/"fwd" prefix.
	removeBlob := func(s string) string {
		for i, c := range s {
			if i == 0 {
				if c != '[' {
					return s
				}
			} else if c == '[' {
				return s
			} else if c == ']' {
				s = s[i+1:]                     // Past [...].
				s = strings.TrimRight(s, " \t") // *WSP
				return s
			}
		}
		return s
	}
	//
	removeLeader := func(s string) string {
		if strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\t") {
			s = s[1:] // WSP
		}

		orig := s

		// Remove zero or more subj-blob
		for {
			prevs := s
			s = removeBlob(s)
			if prevs == s {
				break
			}
		}

		if strings.HasPrefix(s, "re") {
			s = s[2:]
		} else if strings.HasPrefix(s, "fwd") {
			s = s[3:]
		} else if strings.HasPrefix(s, "fw") {
			s = s[2:]
		} else {
			return orig
		}
		s = strings.TrimLeft(s, " \t") // *WSP
		s = removeBlob(s)
		if !strings.HasPrefix(s, ":") {
			return orig
		}
		s = s[1:]
		isResponse = true
		return s
	}

	for {
		//, remove trailing "(fwd)" or WSP, Step 2.
		for {
			prevs := s
			s = strings.TrimRight(s, " \t")
			if before, ok := strings.CutSuffix(s, "(fwd)"); ok {
				s = before
				isResponse = true
			}
			if s == prevs {
				break
			}
		}

		for {
			prevs := s
			s = removeLeader(s) // Step 3.
			if ns := removeBlob(s); ns != "" {
				s = ns // Step 4.
			}
			// Step 5,
			if s == prevs {
				break
			}
		}

		// Step 6.
		if strings.HasPrefix(s, "[fwd:") && strings.HasSuffix(s, "]") {
			s = s[len("[fwd:") : len(s)-1]
			isResponse = true
			continue // From step 2 again.
		}
		break
	}
	if !allowNull && strings.ContainsRune(s, 0) {
		s = ""
	}
	return s, isResponse
}
