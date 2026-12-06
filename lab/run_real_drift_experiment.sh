#!/usr/bin/env bash
set -euo pipefail

project_dir="${1:-/home/migr_user/safe-vm-migration}"
api_base="${API_BASE:-http://127.0.0.1:8000}"
vm_name="${DRIFT_VM_NAME:-nir4-test-vm}"
changed_memory_kib="${DRIFT_MEMORY_KIB:-655360}"
changed_vcpus="${DRIFT_VCPUS:-2}"
extra_disk_path="${DRIFT_DISK_PATH:-/var/lib/libvirt/images/nir4-drift-extra.qcow2}"
interval_seconds="${DRIFT_INTERVAL_SECONDS:-120}"

cd "$project_dir"

result_dir="lab/results"
mkdir -p "$result_dir"
request_template="lab/inspection-request-persistence.json"
work_dir="$(mktemp -d /tmp/nir4-real-drift.XXXXXX)"
xml_backup="$work_dir/${vm_name}.xml"

original_max_kib="$(sudo virsh dominfo "$vm_name" | awk -F: '/^Max memory/ {gsub(/[^0-9]/, "", $2); print $2}')"
original_current_kib="$(sudo virsh dominfo "$vm_name" | awk -F: '/^Used memory/ {gsub(/[^0-9]/, "", $2); print $2}')"
original_state="$(sudo virsh domstate "$vm_name" | tr -d '\r')"

if [[ "$original_state" != "shut off" ]]; then
  echo "Ошибка: для безопасного изменения постоянной конфигурации ВМ $vm_name должна быть выключена." >&2
  exit 1
fi

sudo virsh dumpxml "$vm_name" > "$xml_backup"

restore_vm() {
  if [[ -s "$xml_backup" ]]; then
    sudo virsh define "$xml_backup" >/dev/null || true
  fi
  if [[ "$extra_disk_path" == "/var/lib/libvirt/images/nir4-drift-extra.qcow2" ]]; then
    sudo rm -f -- "$extra_disk_path"
  fi
  rm -rf -- "$work_dir"
}
trap restore_vm EXIT INT TERM

run_inspection() {
  local stage="$1"
  local approved_digest="${2:-}"
  local request_file="$work_dir/request-${stage}.json"
  local response_file="$result_dir/real-drift-${stage}.json"

  if [[ -n "$approved_digest" ]]; then
    jq --arg id "REAL-DRIFT-${stage}" --arg digest "$approved_digest" \
      '.migration_id=$id
       | .source_host_id="kvm-source"
       | .destination_host_id="kvm-source"
       | .migration_transport="local"
       | .migration_transport_encrypted=true
       | .approved_configuration_digest=$digest' \
      "$request_template" > "$request_file"
  else
    jq --arg id "REAL-DRIFT-${stage}" \
      '.migration_id=$id
       | .source_host_id="kvm-source"
       | .destination_host_id="kvm-source"
       | .migration_transport="local"
       | .migration_transport_encrypted=true
       | del(.approved_configuration_digest)' \
      "$request_template" > "$request_file"
  fi

  curl -fsS -X POST "$api_base/api/v1/inspection/run" \
    -H 'Content-Type: application/json' \
    --data-binary "@$request_file" > "$response_file"
  jq -e '.result.configuration_digest != null' "$response_file" >/dev/null
}

wait_for_next_stage() {
  printf 'Ожидание %s секунд до следующей контрольной точки...\n' "$interval_seconds"
  sleep "$interval_seconds"
}

echo "С0: выполняется инспекция исходной конфигурации ($original_current_kib КиБ)."
run_inspection C0
baseline_digest="$(jq -r '.result.configuration_digest' "$result_dir/real-drift-C0.json")"
wait_for_next_stage

echo "С1: память ВМ изменяется с $original_current_kib до $changed_memory_kib КиБ."
sudo virsh setmaxmem "$vm_name" "${changed_memory_kib}K" --config
sudo virsh setmem "$vm_name" "${changed_memory_kib}K" --config
run_inspection C1 "$baseline_digest"
wait_for_next_stage

echo "С2: число vCPU изменяется до $changed_vcpus, добавляется отдельный тестовый диск."
sudo virsh setvcpus "$vm_name" "$changed_vcpus" --maximum --config
sudo virsh setvcpus "$vm_name" "$changed_vcpus" --config
sudo rm -f -- "$extra_disk_path"
sudo qemu-img create -f qcow2 "$extra_disk_path" 64M >/dev/null
sudo virsh attach-disk "$vm_name" "$extra_disk_path" vdb \
  --targetbus virtio --subdriver qcow2 --config >/dev/null
run_inspection C2 "$baseline_digest"
wait_for_next_stage

echo "С3: исходная конфигурация ВМ восстанавливается."
sudo virsh define "$xml_backup" >/dev/null
sudo rm -f -- "$extra_disk_path"
run_inspection C3 "$baseline_digest"

c0_digest="$(jq -r '.result.configuration_digest' "$result_dir/real-drift-C0.json")"
c1_digest="$(jq -r '.result.configuration_digest' "$result_dir/real-drift-C1.json")"
c2_digest="$(jq -r '.result.configuration_digest' "$result_dir/real-drift-C2.json")"
c3_digest="$(jq -r '.result.configuration_digest' "$result_dir/real-drift-C3.json")"
c1_sec11="$(jq '[.result.security_findings[]? | select(.rule_id=="SEC-11")] | length' "$result_dir/real-drift-C1.json")"
c2_sec11="$(jq '[.result.security_findings[]? | select(.rule_id=="SEC-11")] | length' "$result_dir/real-drift-C2.json")"
c3_sec11="$(jq '[.result.security_findings[]? | select(.rule_id=="SEC-11")] | length' "$result_dir/real-drift-C3.json")"

if [[ "$c0_digest" == "$c1_digest" || "$c1_digest" == "$c2_digest" || "$c0_digest" != "$c3_digest" || "$c1_sec11" -lt 1 || "$c2_sec11" -lt 1 || "$c3_sec11" -ne 0 ]]; then
  echo "Эксперимент не прошёл контрольные проверки." >&2
  exit 2
fi

jq -n \
  --arg vm "$vm_name" \
  --argjson original_memory_kib "$original_current_kib" \
  --argjson changed_memory_kib "$changed_memory_kib" \
  --argjson changed_vcpus "$changed_vcpus" \
  --arg c0_digest "$c0_digest" \
  --arg c1_digest "$c1_digest" \
  --arg c2_digest "$c2_digest" \
  --arg c3_digest "$c3_digest" \
  '{
    experiment: "real-configuration-drift",
    vm: $vm,
    original_memory_kib: $original_memory_kib,
    changed_memory_kib: $changed_memory_kib,
    stages: [
      {stage:"C0", state:"baseline", drift:0, configuration_digest:$c0_digest, sec11:false},
      {stage:"C1", state:"memory_changed", memory_kib:$changed_memory_kib, drift:1, configuration_digest:$c1_digest, sec11:true},
      {stage:"C2", state:"vcpu_and_disk_changed", vcpus:$changed_vcpus, extra_disk:true, drift:1, configuration_digest:$c2_digest, sec11:true},
      {stage:"C3", state:"restored", drift:0, configuration_digest:$c3_digest, sec11:false}
    ],
    passed:true
  }' | tee "$result_dir/real-drift-experiment.json"

printf '\nЭксперимент завершён: проверены изменения памяти, vCPU и диска; конфигурация ВМ восстановлена.\n'
