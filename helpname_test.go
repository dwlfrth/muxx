package main

import (
	"strings"
	"testing"
)

// Usage, flag descriptions and help texts name the program as it is run.
func TestHelpName(t *testing.T) {
	help := func(words string) (usage, helpText string) {
		t.Helper()
		for _, c := range cmds {
			if strings.Join(c.words, " ") == words {
				c.gather()
				return c.makeUsage(), c.help
			}
		}
		t.Fatalf("command %q not found", words)
		return
	}

	usage, text := help("stop")
	if !strings.Contains(usage, "usage: muxx stop") || !strings.HasPrefix(text, "Shut muxx down") {
		t.Fatalf("got usage %q and help %q", usage, text)
	}
	usage, text = help("quickstart")
	if !strings.Contains(usage, "so muxx won't listen") || !strings.Contains(text, "muxx quickstart") {
		t.Fatalf("got usage %q and help %q", usage, text)
	}
}
