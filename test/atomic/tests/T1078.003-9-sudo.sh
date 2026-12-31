# Reactivate a locked/expired account (Linux) (d2b95631-62d7-45a3-aaef-0972cea97931)
# As: user
# Expect: Account or access changed with sudo,Cron jobs, services, accounts or SSH access changed
# Changed: each command has sudo in front.
sudo useradd --shell /bin/bash --create-home --password $(openssl passwd -1 art) art
sudo usermod --lock art
sudo usermod --expiredate "1" art
sudo usermod --unlock art
sudo usermod --expiredate "99999" art
sudo su -c whoami art
sudo userdel -r art
