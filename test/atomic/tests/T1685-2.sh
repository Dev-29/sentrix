# Disable journal logging via systemctl utility (c3a377f9-1203-4454-aa35-9d391d34768f)
# As: root
# Expect: Logging stopped or logs deleted with sudo
sudo systemctl stop systemd-journald #disables journal logging
sudo systemctl start systemd-journald #starts journal service
sudo systemctl enable systemd-journald #starts journal service automatically at boot time
