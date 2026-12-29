// Package moxvar provides the version of a muxx build.
package moxvar

import (
	"regexp"
	"runtime"
	"runtime/debug"
)

// Version is set at runtime based on the Go module used to build: the name, the
// release (see Distribution), and the commit and Go version of the build, e.g.
// "muxx 202611191730 (20261119173012-0123456789ab-go1.27.5)".
var Version string

// baseVersion is the version from the Go build, without name and release.
var baseVersion string

func init() {
	// An invalid release would make invalid headers at runtime.
	if err := checkDistribution(Distribution); err != nil {
		panic(err)
	}
	setBaseVersion()
	baseVersion = Version
	Version = withDistribution(Distribution, baseVersion)
}

func setBaseVersion() {
	Version = "(devel)"

	defer func() {
		Version += "-" + runtime.Version()
	}()

	buildInfo, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	Version = commitStamp(buildInfo.Main.Version)
	if Version == "(devel)" {
		var vcsRev, vcsMod string
		for _, setting := range buildInfo.Settings {
			if setting.Key == "vcs.revision" {
				vcsRev = setting.Value
			} else if setting.Key == "vcs.modified" {
				vcsMod = setting.Value
			}
		}
		if vcsRev == "" {
			return
		}
		Version = vcsRev
		switch vcsMod {
		case "false":
		case "true":
			Version += "+modifications"
		default:
			Version += "+unknown"
		}
	}
}

// Matches the version number at the start of the version Go gives a commit without
// a version tag of its own, e.g. "v0.0.18-0." in
// "v0.0.18-0.20261119173012-0123456789ab".
var commitVersionRegexp = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+-(?:[0-9A-Za-z.]+\.)?([0-9]{14}-[0-9a-f]{12})`)

// commitStamp returns version v from the Go build with only the time and hash of
// its commit, and "+dirty" for local changes. Go counts the number before them from
// the newest "v" tag, which is mox's last release: it says nothing about muxx.
// Other versions are returned as they are.
func commitStamp(v string) string {
	return commitVersionRegexp.ReplaceAllString(v, "$1")
}
