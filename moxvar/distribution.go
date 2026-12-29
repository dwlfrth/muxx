package moxvar

import (
	"fmt"
	"regexp"
	"strings"
)

// Distribution is "muxx-" and the release. Release builds set it with -ldflags -X
// to the name of the release tag, e.g. "muxx-202611191730"; every other build is
// "muxx-dev".
var Distribution = "muxx-dev"

// distributionRegexp matches valid values for Distribution. The release ends up in
// the version and in User-Agent headers, so it is kept to letters, digits and dots.
var distributionRegexp = regexp.MustCompile(`^muxx-[A-Za-z0-9.]+$`)

// checkDistribution returns an error if dist is not valid.
func checkDistribution(dist string) error {
	if !distributionRegexp.MatchString(dist) {
		return fmt.Errorf("invalid distribution %q set at build time, must be \"muxx-\" followed by a release of letters, digits and dots, e.g. \"muxx-202611191730\"", dist)
	}
	return nil
}

// release returns the release of distribution dist, e.g. "202611191730", or "dev".
func release(dist string) string {
	return strings.TrimPrefix(dist, "muxx-")
}

// UserAgent returns the value for User-Agent headers, e.g.
// "muxx/202611191730 (20261119173012-...)".
func UserAgent() string {
	return "muxx/" + release(Distribution) + " (" + baseVersion + ")"
}

// SourceRef returns the git ref of muxx's source that this build was made from,
// for links to it: the release tag for a release build, "main" otherwise.
func SourceRef() string {
	if release(Distribution) == "dev" {
		return "main"
	}
	return Distribution
}

// withDistribution returns the version to show for a build with distribution
// dist, based on the version base from the Go build.
func withDistribution(dist, base string) string {
	return "muxx " + release(dist) + " (" + base + ")"
}
