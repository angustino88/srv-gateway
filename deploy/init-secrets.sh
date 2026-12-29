#!/bin/sh
# Creates deploy/secrets/ with new keys and passwords. Files that exist are left alone.
#
# Back the directory up somewhere safe: without gateway_encryption_keys, stored secrets cannot be read.
set -eu
umask 077
directory="$(dirname "$0")/secrets"
mkdir -p "$directory" "$(dirname "$0")/certs"
cd "$directory"

create() {
  if [ -e "$1" ]; then
    echo "kept     $1"
    cat > /dev/null
  else
    # Only the owner can enter the directory. The files are readable so that the container's user can open them.
    cat > "$1"
    chmod 444 "$1"
    echo "created  $1"
  fi
}

openssl rand -hex 24 | tr -d '\n' | create postgres_password
printf 'postgresql://gateway:%s@database/gateway' "$(cat postgres_password)" | create gateway_database_url
printf 'k1:%s' "$(openssl rand -base64 32)" | create gateway_encryption_keys
openssl genpkey -algorithm ed25519 | create gateway_signing_keys
printf '' | create gateway_smtp_password
