#!/usr/bin/env bash
set -euo pipefail

vm_name="nir4-guest-analysis-vm"
image_dir="/var/lib/libvirt/images"
base_name="ubuntu-24.04-minimal-cloudimg-amd64.img"
base_url="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
base_image="${image_dir}/${base_name}"
overlay_image="${image_dir}/${vm_name}.qcow2"
seed_image="${image_dir}/${vm_name}-seed.iso"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if virsh dominfo "${vm_name}" >/dev/null 2>&1; then
  state="$(virsh domstate "${vm_name}" | tr -d '\r')"
  if [[ "${state}" != "running" ]]; then
    virsh start "${vm_name}"
  fi
  printf 'Domain %s already exists; current state: %s\n' "${vm_name}" "$(virsh domstate "${vm_name}")"
  exit 0
fi

install -d -m 0755 "${image_dir}"
if [[ ! -f "${base_image}" ]]; then
  temporary_image="${base_image}.download"
  rm -f -- "${temporary_image}"
  curl -fL --retry 3 --output "${temporary_image}" "${base_url}/${base_name}"
  checksum_line="$(curl -fsSL "${base_url}/SHA256SUMS" | awk -v name="${base_name}" '$2 == name || $2 == "*" name {print $1; exit}')"
  if [[ -z "${checksum_line}" ]]; then
    rm -f -- "${temporary_image}"
    printf 'Unable to find image checksum\n' >&2
    exit 1
  fi
  printf '%s  %s\n' "${checksum_line}" "${temporary_image}" | sha256sum --check --status
  mv -- "${temporary_image}" "${base_image}"
fi

if [[ -e "${overlay_image}" || -e "${seed_image}" ]]; then
  printf 'Refusing to overwrite existing VM image files without an existing domain\n' >&2
  exit 1
fi

qemu-img create -f qcow2 -F qcow2 -b "${base_image}" "${overlay_image}" 6G
xorriso -as mkisofs -quiet -volid cidata -joliet -rock -graft-points \
  -output "${seed_image}" \
  "user-data=${script_dir}/guest-inspection-user-data.yaml" \
  "meta-data=${script_dir}/guest-inspection-meta-data.yaml"

virt-install \
  --name "${vm_name}" \
  --memory 1024 \
  --vcpus 1 \
  --virt-type qemu \
  --import \
  --os-variant generic \
  --disk "path=${overlay_image},format=qcow2,bus=virtio" \
  --disk "path=${seed_image},device=cdrom" \
  --network network=default,model=virtio \
  --graphics none \
  --console pty,target_type=serial \
  --channel unix,target_type=virtio,name=org.qemu.guest_agent.0 \
  --noautoconsole

printf 'Created and started %s\n' "${vm_name}"
