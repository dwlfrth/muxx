package mlog

import (
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// Passwords and message data in protocol traces are only logged at the levels made
// for them: at "trace" they are hidden, so a trace can be shared.
func TestTraceHides(t *testing.T) {
	defer SetConfig(map[string]slog.Level{"": LevelDebug})

	capture := func(level slog.Level) string {
		t.Helper()
		SetConfig(map[string]slog.Level{"": level})
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		stderr := os.Stderr
		os.Stderr = w
		log := New("test", nil)
		log.Trace(LevelTrace, "C: ", []byte("EHLO client.example"))
		log.Trace(LevelTraceauth, "C: ", []byte("AUTH PLAIN c2VjcmV0cGFzcw=="))
		log.Trace(LevelTracedata, "C: ", []byte("Subject: private text"))
		// Through the handler, as a regular log call at a trace level.
		log.Log(noctx, LevelTraceauth, "LOGIN user secretword")
		log.Log(noctx, LevelTracedata, "body of the message")
		os.Stderr = stderr
		w.Close()
		buf, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("reading log output: %v", err)
		}
		return string(buf)
	}

	const auth1, auth2, data1, data2 = "c2VjcmV0cGFzcw==", "secretword", "private text", "body of the message"
	for _, tc := range []struct {
		level      slog.Level
		auth, data bool // Whether shown.
	}{
		{LevelDebug, false, false},
		{LevelTrace, false, false},
		{LevelTraceauth, true, false},
		{LevelTracedata, true, true},
	} {
		out := capture(tc.level)
		name := LevelStrings[tc.level]
		if tc.level == LevelDebug {
			if out != "" {
				t.Fatalf("level %s: trace logged: %q", name, out)
			}
			continue
		}
		if !strings.Contains(out, "EHLO client.example") {
			t.Fatalf("level %s: protocol line missing in %q", name, out)
		}
		if got := strings.Contains(out, auth1) && strings.Contains(out, auth2); got != tc.auth || !tc.auth && (strings.Contains(out, auth1) || strings.Contains(out, auth2)) {
			t.Fatalf("level %s: passwords shown %v, expected %v, in %q", name, got, tc.auth, out)
		}
		if got := strings.Contains(out, data1) && strings.Contains(out, data2); got != tc.data || !tc.data && (strings.Contains(out, data1) || strings.Contains(out, data2)) {
			t.Fatalf("level %s: data shown %v, expected %v, in %q", name, got, tc.data, out)
		}
		if !tc.auth && strings.Count(out, "***") != 2 || !tc.data && strings.Count(out, "...") != 2 {
			t.Fatalf("level %s: expected 2 hidden lines of each kind, got %q", name, out)
		}
	}
}
