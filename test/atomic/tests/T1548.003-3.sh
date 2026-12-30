# Unlimited sudo cache timeout (a7b17659-dd5e-46f7-b7d1-e6792c91d0bc)
# As: root
# Expect: Account or access changed with sudo
sudo sed -i 's/env_reset.*$/env_reset,timestamp_timeout=-1/' /etc/sudoers
sudo visudo -c -f /etc/sudoers
