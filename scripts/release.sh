#!/usr/bin/env bash
# Plan, pack, or publish a kharon source release.
#
# VERSION at the repo root is a single X.Y.Z line (no "v"). CHANGELOG.md
# must contain a "## vX.Y.Z" section for a new version. Workspace crates
# stay at 0.0.0 / publish = false; the version is the git tag.
#
# Subcommands:
#   plan     — write GitHub Actions outputs (and a human summary)
#   archive  — build the attested source tarball (safe to run locally)
#   publish  — create the annotated tag and GitHub release (CI / master only)
set -euo pipefail

usage() {
  cat <<'USAGE' >&2
usage: scripts/release.sh plan|archive|publish

Reads VERSION and CHANGELOG.md at the repo root. Environment:

  VERSION       Override the VERSION file (archive/publish).
  HEADLINE      Tag-message headline (publish); default: first changelog line.
  GITHUB_SHA    Commit to tag and archive; default: HEAD.
  GITHUB_OUTPUT plan writes should_release, version, tag, is_major,
                environment, headline here when set.
USAGE
  exit 2
}

die() {
  printf 'release.sh: %s\n' "$*" >&2
  exit 1
}

repo_root() {
  git rev-parse --show-toplevel
}

# A single dotted triple, no leading "v", no pre-release suffix.
validate_version() {
  local v="$1"
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "VERSION must be X.Y.Z (no v prefix), got ${v@Q}"
}

read_version_file() {
  local file="$1" raw line extra
  [[ -f "$file" ]] || die "missing $file"
  raw="$(tr -d '\r' <"$file")"
  line="$(printf '%s\n' "$raw" | sed -n '1p' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  extra="$(printf '%s\n' "$raw" | sed -n '2,$p' | sed '/^[[:space:]]*$/d')"
  [[ -n "$line" ]] || die "$file is empty"
  [[ -z "$extra" ]] || die "$file must contain a single X.Y.Z line"
  validate_version "$line"
  printf '%s\n' "$line"
}

# Latest vX.Y.Z tag, or empty if there are none. Ignores other tag shapes.
latest_tag() {
  git tag --list 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1 || true
}

# Print the body of "## vX.Y.Z" (heading itself omitted) from CHANGELOG.md.
# The section ends at the next heading that starts with "## " or at EOF.
changelog_section() {
  local file="$1" version="$2"
  [[ -f "$file" ]] || die "missing $file"
  awk -v ver="$version" '
    BEGIN { pat = "^## v" ver "([[:space:]]|$)" }
    $0 ~ pat { on = 1; next }
    on && /^## / { exit }
    on { print }
  ' "$file"
}

# Trim leading and trailing blank lines.
trim_blanks() {
  awk '
    { lines[++n] = $0 }
    END {
      start = 1
      while (start <= n && lines[start] ~ /^[[:space:]]*$/) start++
      end = n
      while (end >= start && lines[end] ~ /^[[:space:]]*$/) end--
      for (i = start; i <= end; i++) print lines[i]
    }
  '
}

extract_notes() {
  local file="$1" version="$2" body
  body="$(changelog_section "$file" "$version" | trim_blanks)"
  [[ -n "$body" ]] || die "CHANGELOG.md has no non-empty ## v${version} section"
  printf '%s\n' "$body"
}

# First non-empty line of the notes, markdown-light stripped, at most 72 chars.
headline_from_notes() {
  local notes="$1" line
  line="$(printf '%s\n' "$notes" | sed '/^[[:space:]]*$/d' | sed -n '1p')"
  line="$(printf '%s\n' "$line" | sed -E 's/^#+[[:space:]]*//; s/\*\*//g; s/^>[[:space:]]*//')"
  if ((${#line} > 72)); then
    line="${line:0:69}..."
  fi
  [[ -n "$line" ]] || die "could not derive a headline from the changelog section"
  printf '%s\n' "$line"
}

major_of() {
  local v="$1"
  v="${v#v}"
  printf '%s\n' "${v%%.*}"
}

# True if new major is greater than the previous tag's major (0.x → 1.0.0 counts).
is_major_bump() {
  local new="$1" prev="${2:-}"
  local new_maj prev_maj
  new_maj="$(major_of "$new")"
  if [[ -z "$prev" ]]; then
    if ((new_maj > 0)); then
      return 0
    fi
    return 1
  fi
  prev_maj="$(major_of "$prev")"
  ((new_maj > prev_maj))
}

# version_cmp a b → -1, 0, or 1 (a < b, a == b, a > b) using sort -V.
version_cmp() {
  local a="$1" b="$2"
  if [[ "$a" == "$b" ]]; then
    printf '0\n'
    return
  fi
  if [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | sed -n '1p')" == "$a" ]]; then
    printf -- '-1\n'
  else
    printf '1\n'
  fi
}

write_output() {
  local key="$1" value="$2"
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    if [[ "$value" == *$'\n'* ]]; then
      local delim
      delim="EOF_$(dd if=/dev/urandom bs=8 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
      {
        printf '%s<<%s\n' "$key" "$delim"
        printf '%s\n' "$value"
        printf '%s\n' "$delim"
      } >>"$GITHUB_OUTPUT"
    else
      printf '%s=%s\n' "$key" "$value" >>"$GITHUB_OUTPUT"
    fi
  fi
}

cmd_plan() {
  local root version prev cmp should is_major environment headline notes tag
  root="$(repo_root)"
  version="$(read_version_file "$root/VERSION")"
  tag="v${version}"
  prev="$(latest_tag || true)"
  should=false
  is_major=false
  environment=
  headline=
  notes=

  if [[ -z "$prev" ]]; then
    should=true
  else
    cmp="$(version_cmp "$version" "${prev#v}")"
    if [[ "$cmp" == "-1" ]]; then
      die "VERSION $version is behind the latest tag $prev"
    elif [[ "$cmp" == "1" ]]; then
      should=true
    else
      should=false
    fi
  fi

  if [[ "$should" == true ]]; then
    notes="$(extract_notes "$root/CHANGELOG.md" "$version")"
    headline="$(headline_from_notes "$notes")"
    if is_major_bump "$version" "$prev"; then
      is_major=true
      environment=release-major
    fi
  fi

  write_output should_release "$should"
  write_output version "$version"
  write_output tag "$tag"
  write_output is_major "$is_major"
  write_output environment "$environment"
  write_output headline "$headline"

  printf 'version=%s tag=%s latest=%s should_release=%s is_major=%s environment=%s\n' \
    "$version" "$tag" "${prev:-none}" "$should" "$is_major" "${environment:-}"
  if [[ -n "$headline" ]]; then
    printf 'headline=%s\n' "$headline"
  fi
}

commit_sha() {
  if [[ -n "${GITHUB_SHA:-}" ]]; then
    printf '%s\n' "$GITHUB_SHA"
  else
    git rev-parse HEAD
  fi
}

archive_names() {
  local version="$1"
  ARCHIVE_NAME="kharon-v${version}.tar.gz"
  CHECKSUM_NAME="kharon-v${version}.tar.gz.sha256"
}

cmd_archive() {
  local root version sha mtime
  root="$(repo_root)"
  cd "$root"
  version="${VERSION:-$(read_version_file "$root/VERSION")}"
  validate_version "$version"
  sha="$(commit_sha)"
  git cat-file -e "${sha}^{commit}" 2>/dev/null || die "not a commit: $sha"
  mtime="$(git log -1 --format=%cI "$sha")"
  archive_names "$version"
  git archive --format=tar --prefix="kharon-v${version}/" --mtime="$mtime" "$sha" \
    | gzip -n >"$ARCHIVE_NAME"
  sha256sum "$ARCHIVE_NAME" >"$CHECKSUM_NAME"
  printf 'wrote %s and %s (sha=%s)\n' "$ARCHIVE_NAME" "$CHECKSUM_NAME" "$sha"
}

release_footer() {
  local version="$1" sha="$2"
  cat <<FOOTER

---

This is a source release. Workspace crates remain unpublished (\`publish = false\`) at the existing internal Cargo version \`0.0.0\`.

The attested source archive is \`kharon-v${version}.tar.gz\`. Verify with:

    gh attestation verify kharon-v${version}.tar.gz --repo CycleFive/kharon

Cut from \`master\` at \`${sha}\` by the release workflow.
FOOTER
}

cmd_publish() {
  local root version sha tag existing notes headline_text notes_file
  root="$(repo_root)"
  cd "$root"

  if [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
    die "publish only runs in GitHub Actions"
  fi
  if [[ "${GITHUB_REF:-}" != "refs/heads/master" ]]; then
    die "publish only runs on master (GITHUB_REF=${GITHUB_REF:-unset})"
  fi

  version="${VERSION:-$(read_version_file "$root/VERSION")}"
  validate_version "$version"
  tag="v${version}"
  sha="$(commit_sha)"
  git cat-file -e "${sha}^{commit}" 2>/dev/null || die "not a commit: $sha"
  notes="$(extract_notes "$root/CHANGELOG.md" "$version")"
  headline_text="${HEADLINE:-$(headline_from_notes "$notes")}"
  [[ -n "$headline_text" ]] || die "empty headline"
  archive_names "$version"
  [[ -f "$ARCHIVE_NAME" ]] || die "missing $ARCHIVE_NAME; run archive first"
  [[ -f "$CHECKSUM_NAME" ]] || die "missing $CHECKSUM_NAME; run archive first"

  git config user.name "github-actions[bot]"
  git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

  if git rev-parse "refs/tags/${tag}" >/dev/null 2>&1; then
    existing="$(git rev-parse "${tag}^{commit}")"
    if [[ "$existing" != "$sha" ]]; then
      die "tag $tag already points at $existing, not $sha"
    fi
    printf 'tag %s already exists at %s\n' "$tag" "$sha"
  else
    git tag -a "$tag" -m "kharon ${tag} — ${headline_text}" "$sha"
    git push origin "refs/tags/${tag}"
    printf 'created annotated tag %s at %s\n' "$tag" "$sha"
  fi

  notes_file="$(mktemp)"
  {
    printf '%s\n' "$notes"
    release_footer "$version" "$sha"
  } >"$notes_file"

  if gh release view "$tag" >/dev/null 2>&1; then
    printf 'GitHub release %s already exists; leaving it unchanged\n' "$tag"
  else
    gh release create "$tag" \
      --title "$tag" \
      --notes-file "$notes_file" \
      --target "$sha" \
      --verify-tag \
      "$ARCHIVE_NAME" \
      "$CHECKSUM_NAME"
    printf 'published GitHub release %s\n' "$tag"
  fi
  rm -f "$notes_file"
}

cmd="${1:-}"
case "$cmd" in
  plan | archive | publish) "cmd_$cmd" ;;
  -h | --help | help) usage ;;
  *) usage ;;
esac
