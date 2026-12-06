#!/usr/bin/env bash
set -euo pipefail

project_dir="${1:-/home/migr_user/safe-vm-migration}"
cd "$project_dir"

audit_file="data/lab-audit-hmac.jsonl"
config_file="config/compatibility_matrix.json"
backup_dir="$(mktemp -d /tmp/nir4-integrity-demo.XXXXXX)"
audit_backup="$backup_dir/audit.jsonl"
config_backup="$backup_dir/compatibility_matrix.json"
audit_changed=0
config_changed=0

restore_files() {
  if [[ "$audit_changed" -eq 1 && -f "$audit_backup" ]]; then
    cp -a "$audit_backup" "$audit_file"
  fi
  if [[ "$config_changed" -eq 1 && -f "$config_backup" ]]; then
    cp -a "$config_backup" "$config_file"
  fi
  curl -fsS http://127.0.0.1:8000/api/v1/audit/verify >/dev/null || true
  curl -fsS http://127.0.0.1:8000/api/v1/security/integrity >/dev/null || true
  rm -rf -- "$backup_dir"
}
trap restore_files EXIT INT TERM

printf 'ДЕМОНСТРАЦИЯ КОНТРОЛЯ ЦЕЛОСТНОСТИ\n\n'
printf 'Исходное состояние:\n'
curl -fsS http://127.0.0.1:8000/api/v1/audit/verify
printf '\n'
curl -fsS http://127.0.0.1:8000/api/v1/security/integrity
printf '\n\n'

cp -a "$audit_file" "$audit_backup"
.venv-lab/bin/python - "$audit_file" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text(encoding="utf-8").splitlines()
if not lines:
    raise SystemExit("Журнал аудита пуст: сначала выполните инспекцию")
record = json.loads(lines[0])
record["source_type"] = f"{record.get('source_type', 'unknown')}-TAMPERED"
lines[0] = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
audit_changed=1
printf 'Нарушена цепочка аудита. Результат проверки:\n'
curl -fsS http://127.0.0.1:8000/api/v1/audit/verify
printf '\nОжидание обновления Prometheus (20 секунд)...\n'
sleep 20
read -r -p 'Сделайте снимок панели аудита, затем нажмите Enter для восстановления... '

cp -a "$audit_backup" "$audit_file"
audit_changed=0
curl -fsS http://127.0.0.1:8000/api/v1/audit/verify >/dev/null
printf '\nЦепочка аудита восстановлена.\n\n'

cp -a "$config_file" "$config_backup"
printf '\n ' >> "$config_file"
config_changed=1
printf 'Нарушена целостность защитной конфигурации. Результат проверки:\n'
curl -fsS http://127.0.0.1:8000/api/v1/security/integrity
printf '\nОжидание обновления Prometheus (20 секунд)...\n'
sleep 20
read -r -p 'Сделайте снимок панели конфигурации, затем нажмите Enter для восстановления... '

cp -a "$config_backup" "$config_file"
config_changed=0
printf '\nВосстановленное состояние:\n'
curl -fsS http://127.0.0.1:8000/api/v1/audit/verify
printf '\n'
curl -fsS http://127.0.0.1:8000/api/v1/security/integrity
printf '\n\nДемонстрация завершена; исходные файлы восстановлены.\n'
