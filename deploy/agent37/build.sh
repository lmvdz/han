#!/usr/bin/env bash
# Builds the Agent37 workspace template `han` from a Linux x86-64 `han` binary, through Agent37's template-build
# API (https://www.agent37.com/docs/agents-api/templates.md): pack this folder with the binary as ./han, upload the
# context, start the build, follow its log until it is published. Re-running publishes a new revision; existing
# instances keep theirs.
#
#   AGENT37_API_KEY=sk_live_… deploy/agent37/build.sh target/x86_64-unknown-linux-gnu/release/han [name]
#
# The key is read from the environment and handed to curl on its standard input, never in an argument or a file.
# Needs bash, curl, tar, gzip, and jq or python3.
set -euo pipefail

BIN=${1:?usage: build.sh <linux x86-64 han binary> [template name]}
NAME=${2:-han}
API=https://api.agent37.com/v1
: "${AGENT37_API_KEY:?AGENT37_API_KEY is not set}"
HERE=$(cd "$(dirname "$0")" && pwd)

[[ $NAME =~ ^[a-z][a-z0-9-]{1,62}$ && $NAME != agent37-* ]] || { echo "bad template name: $NAME" >&2; exit 2; }
# An ELF executable for x86-64: magic 7f 45 4c 46, 64-bit, e_machine 0x3e.
head_hex=$(od -An -tx1 -N20 "$BIN" | tr -d ' \n')
[[ ${head_hex:0:10} == 7f454c4602 && ${head_hex:36:4} == 3e00 ]] || { echo "$BIN is not a Linux x86-64 executable" >&2; exit 2; }

field() { # field <name>: one string or number member of the JSON on stdin
  if command -v jq >/dev/null; then jq -r --arg k "$1" '.[$k] // empty | tostring'
  else python3 -c 'import json,sys; v=json.load(sys.stdin).get(sys.argv[1]); print("" if v is None else v)' "$1"; fi
}
api() { # api <method> <path> [json body]: the key goes in curl's config on stdin
  local method=$1 path=$2 body=${3:-}
  local args=(--fail-with-body -sS -X "$method" "$API$path" --config -)
  if [[ -n $body ]]; then args+=(-H 'Content-Type: application/json' --data-binary "$body"); fi
  printf 'header = "Authorization: Bearer %s"\n' "$AGENT37_API_KEY" | curl "${args[@]}"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/context"
cp "$HERE/Dockerfile" "$HERE/han-instance" "$HERE/han-gate-pi" "$HERE/gate-pi" "$HERE/sudoers-han-gate" "$work/context/"
cp "$BIN" "$work/context/han"
chmod 755 "$work/context/han" "$work/context/han-instance" "$work/context/han-gate-pi" "$work/context/gate-pi"
tar -czf "$work/context.tar.gz" -C "$work/context" .
size=$(wc -c < "$work/context.tar.gz" | tr -d ' ')
echo "context: $size bytes"

build=$(api POST /template-builds "{\"name\":\"$NAME\",\"size_bytes\":$size,\"description\":\"HAN instance: person node, agent session, executor\"}")
id=$(field id <<<"$build")
url=$(field upload_url <<<"$build")
[[ -n $id && -n $url ]] || { echo "no build: $build" >&2; exit 1; }
echo "build $id"
# The upload URL is itself a credential: it is used here only, never printed.
curl --fail-with-body -sS -X PUT "$url" -H 'Expect:' --data-binary @"$work/context.tar.gz" >/dev/null
api POST "/template-builds/$id/start" '{}' >/dev/null

offset=0
deadline=$((SECONDS + 50 * 60))
while :; do
  chunk=$(api GET "/template-builds/$id/logs?offset=$offset")
  data=$(field data <<<"$chunk")
  [[ -n $data ]] && printf '%s' "$data"
  next=$(field offset <<<"$chunk"); offset=${next:-$offset}
  case $(field status <<<"$chunk") in
    succeeded)
      echo
      api GET "/template-builds/$id" | { if command -v jq >/dev/null; then jq -c '.template'; else python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("template")))'; fi; }
      echo "template $NAME published"
      exit 0 ;;
    failed)
      echo
      api GET "/template-builds/$id" | { if command -v jq >/dev/null; then jq -c '.error'; else python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("error")))'; fi; } >&2
      exit 1 ;;
  esac
  (( SECONDS < deadline )) || { echo "build $id still running after 50 minutes" >&2; exit 1; }
  sleep 5
done
