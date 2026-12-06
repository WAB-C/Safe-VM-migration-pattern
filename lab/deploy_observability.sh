#!/usr/bin/env bash
set -euo pipefail

project_dir="${1:-/home/migr_user/safe-vm-migration}"
cd "$project_dir"

if [[ ! -f .env.lab ]]; then
  postgres_password="$(openssl rand -hex 24)"
  grafana_password="$(openssl rand -hex 18)"
  umask 077
  {
    printf 'POSTGRES_PASSWORD=%s\n' "$postgres_password"
    printf 'GRAFANA_ADMIN_USER=admin\n'
    printf 'GRAFANA_ADMIN_PASSWORD=%s\n' "$grafana_password"
    printf 'GRAFANA_DB_PASSWORD=%s\n' "$(openssl rand -hex 24)"
    printf 'DATABASE_URL=postgresql://vm_analysis:%s@127.0.0.1:55432/vm_analysis\n' "$postgres_password"
    printf 'OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318\n'
    printf 'SECURITY_INTEGRITY_KEY=%s\n' "$(openssl rand -hex 32)"
  } > .env.lab
fi

if ! grep -q '^GRAFANA_DB_PASSWORD=' .env.lab; then
  printf 'GRAFANA_DB_PASSWORD=%s\n' "$(openssl rand -hex 24)" >> .env.lab
fi
if ! grep -q '^SECURITY_INTEGRITY_KEY=' .env.lab; then
  printf 'SECURITY_INTEGRITY_KEY=%s\n' "$(openssl rand -hex 32)" >> .env.lab
fi

chmod 600 .env.lab

.venv-lab/bin/python -m pip install -r requirements.txt

set -a
. ./.env.lab
set +a
.venv-lab/bin/python -m lab.manage_security_integrity generate
.venv-lab/bin/python -m lab.manage_security_integrity verify

sudo install -m 0644 lab/nir4-analysis.service /etc/systemd/system/nir4-analysis.service
sudo systemctl daemon-reload

sudo docker compose --env-file .env.lab -f compose.lab.yaml config --quiet

pull_completed=false
for attempt in 1 2 3 4; do
  printf 'Pulling monitoring images (attempt %s of 4)...\n' "$attempt"
  if sudo docker compose --env-file .env.lab -f compose.lab.yaml pull; then
    pull_completed=true
    break
  fi
  sleep 10
done

if [[ "$pull_completed" != true ]]; then
  printf 'Unable to pull all monitoring images after four attempts.\n' >&2
  exit 1
fi

sudo docker compose --env-file .env.lab -f compose.lab.yaml up -d

postgres_ready=false
for _ in $(seq 1 30); do
  if sudo docker compose --env-file .env.lab -f compose.lab.yaml exec -T postgres \
      pg_isready -U vm_analysis -d vm_analysis >/dev/null 2>&1; then
    postgres_ready=true
    break
  fi
  sleep 2
done

if [[ "$postgres_ready" != true ]]; then
  printf 'PostgreSQL did not become ready within 60 seconds.\n' >&2
  exit 1
fi

sudo docker compose --env-file .env.lab -f compose.lab.yaml exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U vm_analysis -d vm_analysis \
  -v reader_password="$GRAFANA_DB_PASSWORD" < lab/create_grafana_reader.sql

sudo systemctl restart nir4-analysis.service
sudo systemctl is-active --quiet nir4-analysis.service

printf 'Observability deployment completed.\n'
printf 'Grafana credentials are stored in %s/.env.lab (mode 600).\n' "$project_dir"
sudo docker compose --env-file .env.lab -f compose.lab.yaml ps
