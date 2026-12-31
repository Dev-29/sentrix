# Reactivate a locked/expired account (Linux) (d2b95631-62d7-45a3-aaef-0972cea97931)
# As: root
# Expect: Cron jobs, services, accounts or SSH access changed
useradd --shell /bin/bash --create-home --password $(openssl passwd -1 art) art
usermod --lock art
usermod --expiredate "1" art
usermod --unlock art
usermod --expiredate "99999" art
su -c whoami art
userdel -r art
