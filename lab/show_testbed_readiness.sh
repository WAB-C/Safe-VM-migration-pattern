#!/usr/bin/env bash
set -u

project_dir="${1:-/home/migr_user/safe-vm-migration}"
cd "$project_dir"

printf 'ИСПЫТАТЕЛЬНЫЙ СТЕНД KVM/LIBVIRT — ГОТОВНОСТЬ\n'
printf 'Узел: %s    Дата: %s\n\n' "$(hostname)" "$(date '+%d.%m.%Y %H:%M:%S %Z')"

printf '1. СЛУЖБА АНАЛИЗА\n'
systemctl --no-pager --full status nir4-analysis.service | sed -n '1,7p'

printf '\n2. ТЕСТОВАЯ ВИРТУАЛЬНАЯ МАШИНА\n'
sudo virsh list --all

printf '\n3. КОНТЕЙНЕРЫ ХРАНЕНИЯ И НАБЛЮДАЕМОСТИ\n'
sudo docker compose --env-file .env.lab -f compose.lab.yaml ps \
  --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'

printf '\n4. ПРОВЕРКА API\n'
curl -fsS http://127.0.0.1:8000/health
printf '\n'
