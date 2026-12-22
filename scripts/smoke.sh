#!/usr/bin/env bash
# End-to-end smoke test. Builds and starts a throwaway compose stack (project
# "sxsmoke", own ports, mailpit via docker-compose.smoke.yml; images built locally via
# docker-compose.build.yml, or with SMOKE_PREBUILT=1 the already-present ghcr.io images are used as-is), then: login,
# resumable (tus) upload of a 210 MiB random file with a simulated interruption,
# download + sha256 compare, and the one-time share flow (invitation and
# verification code fetched from the mailpit API, recipient download + sha256), then a .txt
# preview rendered by the worker, viewed through a view-only watermarked share (download 403), a
# trace-marked PNG download traced back to its recipient (phase 4), and an upload request: uploader
# OTP, tus upload of a clean file and EICAR, ClamAV verdicts, gating and notification mails (phase 5).
# The clamav service downloads signatures on first start, so the scan wait allows 15 minutes.
# Tears everything down (volumes included) and removes its temporary .env.
#   scripts/smoke.sh        (SMOKE_PREBUILT=1 to skip the build; refuses to run if a ./.env already exists)
set -euo pipefail
cd "$(dirname "$0")/.."

[ ! -e .env ] || { echo "refusing to overwrite existing .env; move it away first"; exit 1; }
SIZE_MB=${SIZE_MB:-210}
CHUNK=$((64 * 1024 * 1024))
BASE=https://localhost:58443
MAILPIT=http://localhost:58025
ADMIN=admin@example.com
PASS=smoke-test-passphrase-123
RCPT=recipient@example.org
tmp=$(mktemp -d)
if [ "${SMOKE_PREBUILT:-}" = 1 ]; then BUILD_F=; UP_ARGS=; else BUILD_F="-f docker-compose.build.yml"; UP_ARGS=--build; fi
# shellcheck disable=SC2086
dc() { docker compose -p sxsmoke -f docker-compose.yml $BUILD_F -f docker-compose.smoke.yml "$@"; }
cleanup() { dc down -v >/dev/null 2>&1 || true; rm -rf "$tmp" .env; }
trap cleanup EXIT

cat >.env <<ENV
SX_DOMAIN=localhost
SX_HTTP_PORT=58080
SX_HTTPS_PORT=58443
POSTGRES_PASSWORD=$(openssl rand -hex 24)
SX_WORKER_DB_PASSWORD=$(openssl rand -hex 24)
SX_MASTER_KEYS=1:$(openssl rand -base64 32)
SX_ACTIVE_KEY_ID=1
SX_INIT_ADMIN_EMAIL=$ADMIN
SX_INIT_ADMIN_PASSWORD=$PASS
SX_SMTP_HOST=unused
SX_SMTP_FROM=noreply@example.com
ENV
if [ "${SMOKE_PREBUILT:-}" = 1 ]; then
  for img in $(dc config --images | grep ghcr.io/tntrock); do
    docker image inspect "$img" >/dev/null 2>&1 || { echo "SMOKE_PREBUILT=1 but image $img is not present locally; pull or build it first"; exit 1; }
  done
fi
dc up -d $UP_ARGS

c() { curl -fsSk -b "$tmp/jar" -c "$tmp/jar" -H "Origin: $BASE" "$@"; }
r() { curl -fsSk -b "$tmp/rjar" -c "$tmp/rjar" -H "Origin: $BASE" "$@"; }

for _ in $(seq 60); do
  [ "$(curl -fsSk "$BASE/healthz" 2>/dev/null || true)" = ok ] && break
  sleep 2
done
[ "$(curl -fsSk "$BASE/healthz")" = ok ] || { echo "healthz failed"; exit 1; }
echo "healthz ok"

printf '{"email":"%s","password":"%s"}' "$ADMIN" "$PASS" |
  c -H 'Content-Type: application/json' --data-binary @- "$BASE/api/auth/login" >/dev/null
echo "login ok"

head -c $((SIZE_MB * 1024 * 1024)) /dev/urandom >"$tmp/in.bin"
total=$(stat -c %s "$tmp/in.bin")
want=$(sha256sum "$tmp/in.bin" | cut -d' ' -f1)

name=$(printf 'smoke.bin' | base64)
loc=$(c -D - -o /dev/null -X POST -H 'Tus-Resumable: 1.0.0' -H "Upload-Length: $total" \
  -H "Upload-Metadata: filename $name" "$BASE/api/uploads/" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')
echo "created $loc"
case "$loc" in http*) url=$loc ;; *) url=$BASE$loc ;; esac

patch() { # offset, length -> prints response headers
  dd if="$tmp/in.bin" bs=1M iflag=skip_bytes,count_bytes skip="$1" count="$2" 2>/dev/null |
    c -D - -o /dev/null -X PATCH -H 'Tus-Resumable: 1.0.0' -H 'Content-Type: application/offset+octet-stream' \
      -H "Upload-Offset: $1" --data-binary @- "$url" | tr -d '\r'
}
patch 0 $CHUNK >/dev/null
echo "first part sent; simulating interruption"
off=$(c -I -H 'Tus-Resumable: 1.0.0' "$url" | tr -d '\r' | awk 'tolower($1)=="upload-offset:"{print $2}')
[ "$off" = "$CHUNK" ] || { echo "expected offset $CHUNK, got $off"; exit 1; }
echo "resuming from $off"
id=$(patch "$off" $((total - off)) | awk 'tolower($1)=="x-sx-file-id:"{print $2}')
[ -n "$id" ] || { echo "no file id after final PATCH"; exit 1; }

c -o "$tmp/out.bin" "$BASE/api/files/$id/content"
got=$(sha256sum "$tmp/out.bin" | cut -d' ' -f1)
[ "$got" = "$want" ] || { echo "sha256 mismatch: $got != $want"; exit 1; }
echo "owner download ok, sha256 $want"

# --- one-time share: invitation + verification code come from mailpit ---
# mail_body <pattern>: poll mailpit (up to 60 s) for the newest mail to $RCPT whose text matches the sed
# expression and print the captured group.
mail_body() { # <sed expr> [recipient]
  local mid text out to=${2:-$RCPT}
  for _ in $(seq 60); do
    mid=$(curl -fsS "$MAILPIT/api/v1/search?query=to:$to" | grep -o '"ID":"[^"]*"' | head -1 | cut -d'"' -f4 || true)
    if [ -n "$mid" ]; then
      text=$(curl -fsS "$MAILPIT/api/v1/message/$mid")
      out=$(printf '%s' "$text" | sed -n "$1" | head -1)
      [ -n "$out" ] && { printf '%s' "$out"; return 0; }
    fi
    sleep 1
  done
  echo "no matching mail to $to" >&2
  return 1
}

exp=$(date -u -d '+2 days' +%Y-%m-%dT%H:%M:%SZ)
printf '{"file_ids":["%s"],"emails":["%s"],"allow_download":true,"max_views":1,"expires_at":"%s","message":"smoke"}' "$id" "$RCPT" "$exp" |
  c -H 'Content-Type: application/json' --data-binary @- "$BASE/api/shares" >/dev/null
tok=$(mail_body 's#.*/s/\([A-Za-z0-9_-]*\).*#\1#p')
echo "invitation token received"

curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null # so the next mail is the code
printf '{"email":"%s"}' "$RCPT" | r -H 'Content-Type: application/json' --data-binary @- "$BASE/api/s/$tok/code" >/dev/null
code=$(mail_body 's/.*驗證碼是：\([0-9]\{6\}\).*/\1/p')
printf '{"email":"%s","code":"%s"}' "$RCPT" "$code" |
  r -H 'Content-Type: application/json' --data-binary @- "$BASE/api/s/$tok/verify" >/dev/null
echo "recipient verified"

r -o "$tmp/shared.bin" "$BASE/api/s/$tok/files/$id/content"
got=$(sha256sum "$tmp/shared.bin" | cut -d' ' -f1)
[ "$got" = "$want" ] || { echo "share sha256 mismatch: $got != $want"; exit 1; }
echo "PASS: ${SIZE_MB} MiB round-trip and one-time share, sha256 $want"

# --- online viewer: .txt preview rendered by the worker, view-only watermarked share ---
printf '第一段：安全檔案交換的冒煙測試。\n\n第二段：僅能線上檢視，頁面帶浮水印。\n' >"$tmp/note.txt"
tname=$(printf 'note.txt' | base64)
tloc=$(c -D - -o /dev/null -X POST -H 'Tus-Resumable: 1.0.0' -H "Upload-Length: $(stat -c %s "$tmp/note.txt")" \
  -H "Upload-Metadata: filename $tname" "$BASE/api/uploads/" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')
case "$tloc" in http*) ;; *) tloc=$BASE$tloc ;; esac
tid=$(c -D - -o /dev/null -X PATCH -H 'Tus-Resumable: 1.0.0' -H 'Content-Type: application/offset+octet-stream' \
  -H 'Upload-Offset: 0' --data-binary @"$tmp/note.txt" "$tloc" | tr -d '\r' | awk 'tolower($1)=="x-sx-file-id:"{print $2}')
[ -n "$tid" ] || { echo "no file id for note.txt"; exit 1; }

st=
for _ in $(seq 60); do
  st=$(c "$BASE/api/files" | grep -o "\"id\":\"$tid\"[^}]*" | sed -n 's/.*"preview_status":"\([a-z_]*\)".*/\1/p')
  [ "$st" = ready ] && break
  case "$st" in failed|unsupported|too_large) break ;; esac
  sleep 2
done
[ "$st" = ready ] || { echo "preview not ready after 120 s: '$st'"; dc logs worker | tail -50; exit 1; }
echo "preview ready"

curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null
printf '{"file_ids":["%s"],"emails":["%s"],"allow_download":false,"watermark":true,"expires_at":"%s","message":"smoke view"}' "$tid" "$RCPT" "$exp" |
  c -H 'Content-Type: application/json' --data-binary @- "$BASE/api/shares" >/dev/null
vtok=$(mail_body 's#.*/s/\([A-Za-z0-9_-]*\).*#\1#p')
curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null
printf '{"email":"%s"}' "$RCPT" | r -H 'Content-Type: application/json' --data-binary @- "$BASE/api/s/$vtok/code" >/dev/null
code=$(mail_body 's/.*驗證碼是：\([0-9]\{6\}\).*/\1/p')
printf '{"email":"%s","code":"%s"}' "$RCPT" "$code" |
  r -H 'Content-Type: application/json' --data-binary @- "$BASE/api/s/$vtok/verify" >/dev/null
echo "view-only recipient verified"

ct=$(r -D - -o "$tmp/page0.jpg" "$BASE/api/s/$vtok/files/$tid/preview/pages/0" | tr -d '\r' | awk 'tolower($1)=="content-type:"{print $2}')
psize=$(stat -c %s "$tmp/page0.jpg")
[ "$ct" = image/jpeg ] && [ "$psize" -gt 1024 ] || { echo "page 0: content-type '$ct', $psize bytes"; exit 1; }
dl=$(curl -sk -b "$tmp/rjar" -H "Origin: $BASE" -o /dev/null -w '%{http_code}' "$BASE/api/s/$vtok/files/$tid/content")
[ "$dl" = 403 ] || { echo "view-only download: expected 403, got $dl"; exit 1; }
echo "PASS: watermarked page 0 ($psize bytes image/jpeg), view-only download 403"

# tus_put <cookie-fn> <base-url> <name> <length> < body: single-PATCH upload, prints the file id
tus_put() {
  local loc
  loc=$("$1" -D - -o /dev/null -X POST -H 'Tus-Resumable: 1.0.0' -H "Upload-Length: $4" \
    -H "Upload-Metadata: filename $(printf '%s' "$3" | base64 -w0)" "$2" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')
  case "$loc" in http*) ;; *) loc=$BASE$loc ;; esac
  "$1" -D - -o /dev/null -X PATCH -H 'Tus-Resumable: 1.0.0' -H 'Content-Type: application/offset+octet-stream' \
    -H 'Upload-Offset: 0' --data-binary @- "$loc" | tr -d '\r' | awk 'tolower($1)=="x-sx-file-id:"{print $2}'
}

# --- phase 4: trace-marked download, traced back to the recipient by the leaked copy ---
echo 'iVBORw0KGgoAAAANSUhEUgAAAQAAAAEACAIAAADTED8xAAAEM0lEQVR4nOzTUQkAMAxDwQwqfNLHPqshFx5xcJPck0idzT+z1gEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsAI+9OhgAAABAIOZv3SOMG8UIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgABxAS4AAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhCAAAQgAAEIQAACEIAABCAAAQhAAAIQgAAEIAABCEAAAhAgLsAFmEY4A8QADACy7AZ/bGdxWgAAAABJRU5ErkJggg==' | base64 -d >"$tmp/pic.png"
pid=$(tus_put c "$BASE/api/uploads/" pic.png "$(stat -c %s "$tmp/pic.png")" <"$tmp/pic.png")
[ -n "$pid" ] || { echo "no file id for pic.png"; exit 1; }
curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null
printf '{"file_ids":["%s"],"emails":["%s"],"allow_download":true,"watermark":false,"expires_at":"%s","message":"smoke trace"}' "$pid" "$RCPT" "$exp" |
  c -H 'Content-Type: application/json' --data-binary @- "$BASE/api/shares" >/dev/null
ptok=$(mail_body 's#.*/s/\([A-Za-z0-9_-]*\).*#\1#p')
curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null
printf '{"email":"%s"}' "$RCPT" | r -H 'Content-Type: application/json' --data-binary @- "$BASE/api/s/$ptok/code" >/dev/null
code=$(mail_body 's/.*驗證碼是：\([0-9]\{6\}\).*/\1/p')
printf '{"email":"%s","code":"%s"}' "$RCPT" "$code" |
  r -H 'Content-Type: application/json' --data-binary @- "$BASE/api/s/$ptok/verify" >/dev/null
r -o "$tmp/leak.png" "$BASE/api/s/$ptok/files/$pid/content"
cmp -s "$tmp/pic.png" "$tmp/leak.png" && { echo "recipient copy is not marked"; exit 1; }
hits=$(c -F "file=@$tmp/leak.png" "$BASE/api/admin/trace")
case "$hits" in *"\"recipient_email\":\"$RCPT\""*) ;; *) echo "trace: recipient not found: $hits"; exit 1 ;; esac
echo "PASS: marked PNG download traced back to $RCPT ($(printf '%s' "$hits" | grep -o '"via":"[a-z_]*"' | sort -u | tr '\n' ' '))"

# --- phase 5: upload request, uploader OTP, ClamAV scan of a clean file and EICAR ---
UPL=uploader@example.net
u() { curl -fsSk -b "$tmp/ujar" -c "$tmp/ujar" -H "Origin: $BASE" "$@"; }
curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null
printf '{"emails":["%s"],"expires_at":"%s","max_files":5,"max_total_bytes":10485760,"allowed_exts":[],"message":"smoke intake"}' "$UPL" "$exp" |
  c -H 'Content-Type: application/json' --data-binary @- "$BASE/api/requests" >/dev/null
utok=$(mail_body 's#.*/r/\([A-Za-z0-9_-]*\).*#\1#p' "$UPL")
curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null
printf '{"email":"%s"}' "$UPL" | u -H 'Content-Type: application/json' --data-binary @- "$BASE/api/r/$utok/code" >/dev/null
code=$(mail_body 's/.*驗證碼是：\([0-9]\{6\}\).*/\1/p' "$UPL")
printf '{"email":"%s","code":"%s"}' "$UPL" "$code" |
  u -H 'Content-Type: application/json' --data-binary @- "$BASE/api/r/$utok/verify" >/dev/null
echo "uploader verified"

printf 'quarterly numbers, nothing to see here\n' >"$tmp/clean.txt"
# EICAR is piped, never written: host antivirus (e.g. Windows Defender) quarantines it on disk
eicar() { printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'; }
cid=$(tus_put u "$BASE/api/r/$utok/uploads/" clean.txt "$(stat -c %s "$tmp/clean.txt")" <"$tmp/clean.txt")
eid=$(eicar | tus_put u "$BASE/api/r/$utok/uploads/" eicar.txt "$(eicar | wc -c)")
[ -n "$cid" ] && [ -n "$eid" ] || { echo "uploader upload failed: '$cid' '$eid'"; exit 1; }
listed=$(u "$BASE/api/r/$utok/files")
case "$listed" in *clean.txt*eicar.txt*|*eicar.txt*clean.txt*) ;; *) echo "uploader list: $listed"; exit 1 ;; esac
held=$(curl -sk -b "$tmp/jar" -H "Origin: $BASE" -o /dev/null -w '%{http_code}' "$BASE/api/files/$cid/content")
echo "uploaded; owner download before scan -> $held"

scan_of() { c "$BASE/api/files" | grep -o "\"id\":\"$1\"[^}]*" | sed -n 's/.*"scan_status":"\([a-z]*\)".*/\1/p'; }
for _ in $(seq 180); do
  cs=$(scan_of "$cid"); es=$(scan_of "$eid")
  case "$cs$es" in *pending*|"") sleep 5 ;; *) break ;; esac
done
[ "$cs" = clean ] && [ "$es" = infected ] || { echo "scan: clean.txt='$cs' eicar.txt='$es'"; dc logs worker clamav | tail -60; exit 1; }
echo "scan verdicts: clean.txt clean, eicar.txt infected"

c -o "$tmp/clean.out" "$BASE/api/files/$cid/content"
cmp -s "$tmp/clean.txt" "$tmp/clean.out" || { echo "clean file round-trip mismatch"; exit 1; }
q=$(curl -sk -b "$tmp/jar" -H "Origin: $BASE" -o /dev/null -w '%{http_code}' "$BASE/api/files/$eid/content")
[ "$q" = 403 ] || { echo "infected download: expected 403, got $q"; exit 1; }
mail_has() { # <mailpit search query>: wait up to 60 s for a match
  for _ in $(seq 60); do
    curl -fsS -G --data-urlencode "query=$1" "$MAILPIT/api/v1/search" | grep -q '"total":[1-9]' && return 0
    sleep 1
  done
  echo "no mail matching: $1" >&2
  return 1
}
mail_has "to:$ADMIN 偵測到病毒"
mail_has "to:$ADMIN 已上傳檔案"
echo "PASS: upload request -> clean file released, EICAR quarantined (403), owner notified"
