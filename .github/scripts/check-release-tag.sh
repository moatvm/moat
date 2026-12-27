#!/bin/sh
# Checks that a tag can be a release: its commit is on main, and it is named after the version in Cargo.toml.
#
# usage: check-release-tag.sh TAG [MAIN]
set -eu

tag=${1:?usage: check-release-tag.sh TAG [MAIN]}
main=${2:-origin/main}

commit=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || {
	echo "check-release-tag: there is no tag $tag" >&2
	exit 1
}
version=$(git show "$commit:Cargo.toml" | sed -n 's/^version = "\(.*\)"$/\1/p')
if [ "$tag" != "v$version" ]; then
	echo "check-release-tag: the tag is $tag, but the version in Cargo.toml is $version" >&2
	exit 1
fi
if ! git merge-base --is-ancestor "$commit" "$main"; then
	echo "check-release-tag: $tag is not on $main" >&2
	exit 1
fi
echo "check-release-tag: $tag is $commit on $main"
