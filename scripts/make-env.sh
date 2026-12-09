#!/usr/bin/env bash
# make env: create .env from .env.example with random secrets.
set -euo pipefail
if [ -e .env ]; then
  echo ".env already exists; not touching it (delete it first to regenerate, then make down-volumes)"
  exit 0
fi
umask 077
rand() { openssl rand -hex "$1"; }
while IFS= read -r line; do
  case "$line" in
    ADMIN_KEY=change-me)      echo "ADMIN_KEY=$(rand 20)" ;;            # 40 characters, as MISP keys are
    ADMIN_PASSWORD=change-me) echo "ADMIN_PASSWORD=Sm-$(rand 12)-Aa1" ;;  # meets MISP's password policy
    *=change-me)              echo "${line%%=*}=$(rand 16)" ;;
    *)                        echo "$line" ;;
  esac
done < .env.example > .env
echo "wrote .env with random secrets (mode 600). MISP login: $(grep '^ADMIN_EMAIL=' .env | cut -d= -f2), password in .env"
