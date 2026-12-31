# Create a user account on a Linux system (40d8eabd-e394-46f6-8785-b9bfa1d011d2)
# As: user
# Expect: Account or access changed with sudo,Cron jobs, services, accounts or SSH access changed
# Changed: each command has sudo in front.
sudo useradd -M -N -r -s /bin/bash -c evil_account evil_user
sudo userdel evil_user
