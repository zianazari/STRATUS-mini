#!/usr/bin/env bash
# make env: create .env from .env.example with random secrets.
set -euo pipefail
umask 077
rand() { openssl rand -hex "$1"; }
fill() { # one line of .env.example -> the line for .env
  case "$1" in
    ADMIN_KEY=change-me)      echo "ADMIN_KEY=$(rand 20)" ;;            # 40 characters, as MISP keys are
    ADMIN_PASSWORD=change-me) echo "ADMIN_PASSWORD=Sm-$(rand 12)-Aa1" ;;  # meets MISP's password policy
    *=change-me)              echo "${1%%=*}=$(rand 16)" ;;
    *)                        echo "$1" ;;
  esac
}

if [ -e .env ]; then
  # Never change existing values (MISP keeps the first ADMIN_KEY it saw);
  # only add settings that a newer .env.example introduced.
  added=0
  while IFS= read -r line; do
    case "$line" in ''|\#*) continue ;; esac
    if ! grep -q "^${line%%=*}=" .env; then
      fill "$line" >> .env
      echo "added ${line%%=*} to .env"
      added=1
    fi
  done < .env.example
  [ "$added" = 1 ] || echo ".env is up to date"
  exit 0
fi

while IFS= read -r line; do fill "$line"; done < .env.example > .env
echo "wrote .env with random secrets (mode 600). MISP login: $(grep '^ADMIN_EMAIL=' .env | cut -d= -f2), password in .env"
