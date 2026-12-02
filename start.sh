#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")"
export LIVENESS_ENGINE="${LIVENESS_ENGINE:-ekyc}"

uv sync --locked --inexact --python 3.12
if [[ "$LIVENESS_ENGINE" == "ekyc" ]]; then
  if [[ -z "${EKYC_PATH:-}" ]]; then
    git submodule update --init -- vendor/ekyc
  fi
  uv pip install --python .venv --index-url https://download.pytorch.org/whl/cpu torch==2.5.1 torchvision==0.20.1
  uv pip install --python .venv -r requirements-liveness.txt
fi

uv run --no-sync python manage.py migrate --noinput
exec uv run --no-sync python manage.py runserver "$@"
