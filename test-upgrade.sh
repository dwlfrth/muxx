#!/usr/bin/env bash

# note: If testdata/upgradetest.mbox.gz exists it will be imported as part of
# testing the upgrades. If this is a large mailbox, it will highlight performance
# or resource consumption issues during upgrades.

# todo: should we also test with mox.conf and domains.conf files? should "mox backup" and "mox gentestdata" add them, and "mox verifydata" use them?

set -e
# set -x

# We'll set a max memory limit during upgrades. We modify the softlimit when
# importing the potentially large mbox file.
# Currently at 1024MB, needed for upgrading with 500k messages from v0.0.5 to
# v0.0.9 (two new indexes on store.Message).
memlimit=1024000
setlimit() {
	# Not possible on all systems, e.g. macOS.
	ulimit -S -d "$1" 2>/dev/null || echo "cannot set memory limit, continuing without"
}
setlimit $memlimit

(rm -r testdata/upgrade 2>/dev/null || exit 0)
mkdir testdata/upgrade
cd testdata/upgrade

# Check that we can upgrade what we currently generate.
../../muxx gentestdata data
../../muxx verifydata data
../../muxx openaccounts data test0 test1 test2
rm -r data
echo

# For each historic mox release (tags v*, not muxx's own muxx-*) except the first few that
# didn't have the gentestdata command, we generate a data directory for testing
# and simulate upgrading to the currently checked out version.
# The awk command reverses the tags, so we try the previous release first since
# it is the most likely to fail.
tagsrev=$(git tag --sort creatordate --list 'v*' | grep -v '^v0\.0\.[123]$' | awk '{a[i++]=$0} END {for (j=i-1; j>=0;) print a[j--] }')
if test "$tagsrev" = ""; then
	# A fetch with pruneTags removes them, see CLAUDE.md: nothing would be tested.
	echo "no mox release tags (v*) in this clone, fetch them from upstream" >&2
	exit 1
fi
for tag in $tagsrev; do
	echo "Testing upgrade from $tag to current."
	mkdir $tag
	(CGO_ENABLED=0 GOBIN=$PWD/$tag go install github.com/mjl-/mox@$tag)
	# Generate with historic release.
	./$tag/mox gentestdata $tag/data
	# Verify with current code. v0.0.[45] had a message with wrong Size. We don't
	# want to abort the upgrade check because of it.
	if test $tag = v0.0.4 -o $tag = v0.0.5; then
		../../muxx verifydata -skip-size-check $tag/data
	else
		../../muxx verifydata $tag/data
	fi
	echo
	rm -r $tag/data
done

# The same for muxx's own releases (tags muxx-*), newest first: their data has what
# mox's never had, e.g. app passwords, and is what a server has before an upgrade.
# Built from this clone, with the release's own vendored dependencies.
muxxtags=$(git tag --sort -creatordate --list 'muxx-*')
if test "$muxxtags" = ""; then
	echo "no muxx release tags (muxx-*) in this clone, fetch them from origin" >&2
	exit 1
fi
for tag in $muxxtags; do
	echo "Testing upgrade from $tag to current."
	mkdir $tag $tag/src
	git -C ../.. archive $tag | tar -x -C $tag/src
	(cd $tag/src && CGO_ENABLED=0 go build -o ../muxx .)
	rm -r $tag/src
	./$tag/muxx gentestdata $tag/data
	../../muxx verifydata $tag/data
	../../muxx openaccounts $tag/data test0 test1 test2
	echo
	rm -r $tag/data $tag/muxx
done

# Do upgrade from v0.0.5 with big import straight to current. Will create
# multiple new indices so may be heavier during upgrade.
echo "Testing upgrade from v0.0.5 + big import straight to current."
tag=v0.0.5
./$tag/mox gentestdata stepdata
setlimit unlimited
echo 'Importing bulk data for upgrading.'
if test -f ../upgradetest.mbox.gz; then
	gunzip < ../upgradetest.mbox.gz | time ./$tag/mox ximport mbox ./stepdata/accounts/test0 upgradetest /dev/stdin
fi
echo
setlimit $memlimit
time ../../muxx -cpuprof ../../upgrade0-verifydata.cpu.pprof -memprof ../../upgrade0-verifydata.mem.pprof verifydata -skip-size-check stepdata
time ../../muxx -loglevel info -cpuprof ../../upgrade0-openaccounts.cpu.pprof -memprof ../../upgrade0-openaccounts.mem.pprof openaccounts stepdata test0 test1 test2
rm -r stepdata


# Also go step-wise through each released version. Having upgraded step by step
# can have added more schema upgrades to the database files.
tags=$(git tag --sort creatordate --list 'v*' | grep -v '^v0\.0\.[123]$')
first=yes
for tag in $tags; do
	if test "$first" = yes; then
		echo "Starting with test data for $tag."
		./$tag/mox gentestdata stepdata
		echo
		first=
	else
		# v0.0.5 got the ximport command
		if test $tag = v0.0.5 -a -f ../upgradetest.mbox.gz; then
			setlimit unlimited
			echo 'Importing bulk data for upgrading.'
			gunzip < ../upgradetest.mbox.gz | time ./$tag/mox ximport mbox ./stepdata/accounts/test0 upgradetest /dev/stdin
			echo
			setlimit $memlimit
		fi

		echo "Upgrade data to $tag."
		if test $tag = v0.0.4 -o $tag = v0.0.5; then
			time ./$tag/mox verifydata stepdata
		else
			time ./$tag/mox verifydata -skip-size-check stepdata
			time ./$tag/mox openaccounts stepdata test0 test1 test2
		fi
		echo
	fi
done
echo "Testing final upgrade to current."
time ../../muxx -cpuprof ../../upgrade1-verifydata.cpu.pprof -memprof ../../upgrade1-verifydata.mem.pprof verifydata -skip-size-check stepdata
time ../../muxx -loglevel info -cpuprof ../../upgrade1-openaccounts.cpu.pprof -memprof ../../upgrade1-openaccounts.mem.pprof openaccounts stepdata test0 test1 test2
rm -r stepdata
rm */mox
cd ../..
rmdir testdata/upgrade/* testdata/upgrade
