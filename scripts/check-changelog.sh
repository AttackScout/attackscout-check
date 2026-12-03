#!/bin/sh
# Checks CHANGELOG.md against Keep a Changelog 1.1.0 and, when a version is
# given, that this version has its own section with at least one entry.
#
#   scripts/check-changelog.sh            format only
#   scripts/check-changelog.sh 0.2.5      format, and the 0.2.5 section
#
# Used by the CI on every pull request (version read from the Azure DevOps
# extension manifest, bumped at each release) and by the release workflow on
# every tag (version from the tag): a release without its section fails.
set -eu

file=${CHANGELOG:-CHANGELOG.md}
version=${1:-}
version=${version#v}
fail=0
err() {
	echo "CHANGELOG: $*" >&2
	fail=1
}

[ -f "$file" ] || {
	echo "CHANGELOG: $file not found" >&2
	exit 1
}
[ "$(head -n 1 "$file" | tr -d '\r')" = "# Changelog" ] || err "the first line must be '# Changelog'"
grep -q 'keepachangelog.com' "$file" || err "the introduction must link to https://keepachangelog.com"
grep -qx '## \[Unreleased\]' "$file" || err "a '## [Unreleased]' section is required"

# Version headings: '## [X.Y.Z] - YYYY-MM-DD', newest first, each with a link.
tr -d '\r' <"$file" | grep '^## ' | while IFS= read -r line; do
	case $line in
	'## [Unreleased]') ;;
	*)
		echo "$line" | grep -Eq '^## \[[0-9]+\.[0-9]+\.[0-9]+\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$' ||
			{ echo "CHANGELOG: bad heading '$line' (expected '## [X.Y.Z] - YYYY-MM-DD')" >&2; exit 1; }
		;;
	esac
done || fail=1

tr -d '\r' <"$file" | grep '^### ' | while IFS= read -r line; do
	case $line in
	'### Added' | '### Changed' | '### Deprecated' | '### Removed' | '### Fixed' | '### Security') ;;
	*) { echo "CHANGELOG: unknown change type '$line' (Added, Changed, Deprecated, Removed, Fixed, Security)" >&2; exit 1; } ;;
	esac
done || fail=1

versions=$(tr -d '\r' <"$file" | sed -n 's/^## \[\([0-9][0-9.]*\)\] - .*/\1/p')
sorted=$(echo "$versions" | sort -t. -k1,1nr -k2,2nr -k3,3nr)
[ "$versions" = "$sorted" ] || err "versions must be listed newest first"
for v in Unreleased $versions; do
	grep -q "^\[$v\]: https://" "$file" || err "missing link reference '[$v]: https://...' at the end"
done

if [ -n "$version" ]; then
	section=$(tr -d '\r' <"$file" | awk -v v="$version" '
		index($0, "## [" v "] - ") == 1 { on = 1; next }
		/^## / { on = 0 }
		on')
	if ! tr -d '\r' <"$file" | grep -q "^## \[$version\] - "; then
		err "no section for $version: add '## [$version] - YYYY-MM-DD' before releasing"
	elif ! echo "$section" | grep -q '^- '; then
		err "the $version section has no entry"
	fi
fi

[ "$fail" -eq 0 ] || exit 1
echo "CHANGELOG: ok${version:+ (section $version present)}"
