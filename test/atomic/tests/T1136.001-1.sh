# Create a user account on a Linux system (40d8eabd-e394-46f6-8785-b9bfa1d011d2)
# As: root
# Expect: Cron jobs, services, accounts or SSH access changed
useradd -M -N -r -s /bin/bash -c evil_account evil_user
userdel evil_user
