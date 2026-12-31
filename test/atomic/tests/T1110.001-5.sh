# SUDO Brute Force - Debian (ba1bf0b6-f32b-4db0-b7cc-d78cacc76700)
# As: root
# Expect: Cron jobs, services, accounts or SSH access changed,Repeated wrong sudo passwords
# Changed: the script comes from a file instead of the internet.
useradd -G sudo -s /bin/bash -p $(openssl passwd -1 password123) art
su -c "cd /tmp; bash /tmp/sudo_bruteforce.sh" art
userdel -fr art
