# Disable journal logging via sed utility (12e5551c-8d5c-408e-b3e4-63f53b03379f)
# As: root
# Expect: nothing
sudo sed -i 's/Storage=auto/Storage=none/' /etc/systemd/journald.conf
sudo sed -i 's/Storage=none/Storage=auto/' /etc/systemd/journald.conf
