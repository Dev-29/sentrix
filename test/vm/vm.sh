# Functions for throwaway machines under KVM, for tests that need a whole host. Source
# this file. It needs qemu, KVM and curl, but no root.
#
#   vm_start web01 internet    a machine that can reach the internet
#   vm_start web01 isolated    one that can't reach the internet or the network. All it
#                              reaches are the ports in VM_FORWARD, such as "8443:20001
#                              8444:20002": its connections to 10.0.2.100:8443 go to
#                              port 20001 of this computer.
#   vm web01 command...        runs a command in it as an ordinary user, who may use sudo
#   vm_copy web01 file... dir  copies files into it
#
# The machines run Debian 13, or Ubuntu 26.04 with VM_SYSTEM=ubuntu. That is also the
# name of the user. vm_image debian ubuntu gets both images.
#
# VM_PUBLISH="20001:8443" makes port 8443 of a new machine reachable at port 20001 of
# this computer, and of no other.
#
# VM_LAN="192.168.77.10/24" gives a new machine a second network card with this address. All
# such machines of a test share one network, also with broadcasts, and nobody else is in it.
# vm_move web01 10.77.0.10/24 changes the address, as another Wi-Fi does.
#
# Call vm_stop_all at the end. Nothing of the machines remains but their logs, in
# VM_DIR.

declare -A VM_IMAGE=(
  [debian]=debian-13-genericcloud-amd64-20261217-2695.qcow2
  [ubuntu]=ubuntu-26.04-server-cloudimg-amd64-20261212.img
)
declare -A VM_IMAGE_URL=(
  [debian]=https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2
  [ubuntu]=https://cloud-images.ubuntu.com/releases/26.04/release-20261212/ubuntu-26.04-server-cloudimg-amd64.img
)
# As published next to the images
declare -A VM_IMAGE_SUM=(
  [debian]=95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42
  [ubuntu]=3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0
)
VM_CACHE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/dist/vm"
mkdir -p "$VM_CACHE"
VM_DIR="$(mktemp -d "$VM_CACHE/run.XXXXXX")"
VM_MEMORY="${VM_MEMORY:-2048}"
declare -A VM_PORT VM_PID VM_USER

vm_image() { # systems, debian unless given
  local system file
  for system in "${@:-debian}"; do
    file="$VM_CACHE/${VM_IMAGE[$system]}"
    [[ -e "$file" ]] || curl -fsSL --proto-redir '=https' -o "$file" "${VM_IMAGE_URL[$system]}"
    # The length of the sum says which kind it is.
    shasum --check --quiet --algorithm $((${#VM_IMAGE_SUM[$system]} * 4)) <<<"${VM_IMAGE_SUM[$system]}  $file"
  done
}

vm_free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
VM_CARDS=0
VM_LAN_PORT="$(vm_free_port)" # so that every test has a network of its own

vm_start() { # name, internet or isolated
  local name="$1" net="$2" dir="$VM_DIR/$1" system="${VM_SYSTEM:-debian}" port options pair
  mkdir -p "$dir/seed"
  [[ -e "$VM_DIR/key" ]] || ssh-keygen -q -t ed25519 -N '' -C test -f "$VM_DIR/key"
  printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" >"$dir/seed/meta-data"
  printf '#cloud-config\nssh_authorized_keys: ["%s"]\n' "$(<"$VM_DIR/key.pub")" >"$dir/seed/user-data"
  if [[ "$system/$net" == ubuntu/isolated || "${VM_LAN:-}" ]]; then
    # Without "optional", the start would wait two minutes for a name server that can be reached.
    printf 'version: 2\nethernets:\n  net: {match: {macaddress: "52:54:00:12:34:56"}, dhcp4: true, optional: true}\n' >"$dir/seed/network-config"
  fi
  qemu-img create -q -f qcow2 -b "$VM_CACHE/${VM_IMAGE[$system]}" -F qcow2 "$dir/disk.qcow2" 20G
  port="$(vm_free_port)"
  options="user,id=net,hostfwd=tcp:127.0.0.1:$port-:22"
  for pair in ${VM_PUBLISH:-}; do options+=",hostfwd=tcp:127.0.0.1:${pair%:*}-:${pair#*:}"; done
  if [[ "$net" == isolated ]]; then
    options+=",restrict=on"
    # One nc for each connection. Without it, all of them would share a single one.
    for pair in ${VM_FORWARD:-}; do options+=",guestfwd=tcp:10.0.2.100:${pair%:*}-cmd:nc 127.0.0.1 ${pair#*:}"; done
  fi
  local cards=(-netdev "$options" -device virtio-net-pci,netdev=net,mac=52:54:00:12:34:56) mac
  if [[ "${VM_LAN:-}" ]]; then
    mac="$(printf '52:54:00:00:77:%02x' $((++VM_CARDS)))"
    printf '  lan: {match: {macaddress: "%s"}, addresses: ["%s"], optional: true}\n' "$mac" "$VM_LAN" >>"$dir/seed/network-config"
    cards+=(-netdev "socket,id=lan,mcast=239.255.77.1:$VM_LAN_PORT,localaddr=127.0.0.1" -device "virtio-net-pci,netdev=lan,mac=$mac")
  fi
  # With snapshot=on, all changes go to a file in TMPDIR that has no name any more.
  TMPDIR="$dir" qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m "$VM_MEMORY" -display none -serial "file:$dir/console" \
    -drive "file=$dir/disk.qcow2,if=virtio,snapshot=on" \
    -drive "file.driver=vvfat,file.dir=$dir/seed,file.label=CIDATA,format=raw,if=virtio,read-only=on" \
    "${cards[@]}" 2>"$dir/qemu.log" &
  VM_PID[$name]=$! VM_PORT[$name]=$port VM_USER[$name]=$system
  for _ in {1..90}; do
    if vm "$name" true 2>/dev/null; then
      vm "$name" 'cloud-init status --wait >/dev/null'
      return 0
    fi
    kill -0 "${VM_PID[$name]}" 2>/dev/null || break
    sleep 1
  done
  echo "the machine $name didn't start:" >&2
  tail -5 "$dir/qemu.log" "$dir/console" >&2
  return 1
}

vm_options() { echo -i "$VM_DIR/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o BatchMode=yes; }

vm() { # name, command
  local name="$1"
  shift
  # shellcheck disable=SC2046 # the options are words
  ssh $(vm_options) -p "${VM_PORT[$name]}" "${VM_USER[$name]}@127.0.0.1" "$@"
}

vm_copy() { # name, files, directory
  local name="$1"
  shift
  # shellcheck disable=SC2046
  scp -q $(vm_options) -P "${VM_PORT[$name]}" -r "${@:1:$#-1}" "${VM_USER[$name]}@127.0.0.1:${!#}"
}

vm_move() { # name, address/length
  vm "$1" "card=\$(ip -br link | awk '\$3 ~ /^52:54:00:00:77:/ {print \$1}'); sudo ip addr flush dev \$card && sudo ip addr add $2 broadcast + dev \$card"
}

vm_stop_all() {
  local pid
  for pid in "${VM_PID[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${VM_PID[@]}"; do wait "$pid" 2>/dev/null || true; done
}
