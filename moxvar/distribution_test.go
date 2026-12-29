package moxvar

import (
	"testing"
)

// setDistribution sets Distribution for the duration of a test.
func setDistribution(t *testing.T, dist string) {
	t.Helper()
	orig := Distribution
	Distribution = dist
	t.Cleanup(func() { Distribution = orig })
}

func TestVersionAndUserAgent(t *testing.T) {
	const base = "20261119000000-0123456789ab-go1.27.4"

	if got, exp := withDistribution("muxx-202611191730", base), "muxx 202611191730 ("+base+")"; got != exp {
		t.Fatalf("got %q, expected %q", got, exp)
	}
	if got, exp := withDistribution("muxx-dev", base), "muxx dev ("+base+")"; got != exp {
		t.Fatalf("got %q, expected %q", got, exp)
	}

	origBase := baseVersion
	t.Cleanup(func() { baseVersion = origBase })
	baseVersion = base
	setDistribution(t, "muxx-202611191730")
	if got, exp := UserAgent(), "muxx/202611191730 ("+base+")"; got != exp {
		t.Fatalf("user agent: got %q, expected %q", got, exp)
	}
}

// The version shows the commit, without the number Go counts from mox's tags.
func TestCommitStamp(t *testing.T) {
	for v, exp := range map[string]string{
		"v0.0.18-0.20261119000000-0123456789ab":       "20261119000000-0123456789ab",
		"v0.0.18-0.20261119000000-0123456789ab+dirty": "20261119000000-0123456789ab+dirty",
		"v0.0.0-20261119000000-0123456789ab":          "20261119000000-0123456789ab", // Without tags.
		"v1.2.3-rc.1.0.20261119000000-0123456789ab":   "20261119000000-0123456789ab",
		"v0.0.17":       "v0.0.17", // A commit with a version tag.
		"v0.0.17+dirty": "v0.0.17+dirty",
		"(devel)":       "(devel)",
		"":              "",
	} {
		if got := commitStamp(v); got != exp {
			t.Fatalf("commitStamp(%q): got %q, expected %q", v, got, exp)
		}
	}
}

// Only "muxx-" with a release of letters, digits and dots is valid: the release
// ends up in headers.
func TestCheckDistribution(t *testing.T) {
	for _, dist := range []string{"muxx-dev", "muxx-202611191730", "muxx-1.2"} {
		if err := checkDistribution(dist); err != nil {
			t.Errorf("checkDistribution(%q): %v, expected valid", dist, err)
		}
	}
	for _, dist := range []string{"", "muxx", "mox-1", "-1", "Muxx-1", "muxx-1\n", "muxx-", "muxx--1", "muxx-1 2", "muxx-ü"} {
		if err := checkDistribution(dist); err == nil {
			t.Errorf("checkDistribution(%q): no error, expected invalid", dist)
		}
	}
}

func TestSourceRef(t *testing.T) {
	for dist, exp := range map[string]string{"muxx-202611191730": "muxx-202611191730", "muxx-dev": "main"} {
		setDistribution(t, dist)
		if got := SourceRef(); got != exp {
			t.Errorf("SourceRef() with distribution %q: got %q, expected %q", dist, got, exp)
		}
	}
}
