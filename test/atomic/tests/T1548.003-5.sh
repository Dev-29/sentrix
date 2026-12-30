# Disable tty_tickets for sudo caching (91a60b03-fb75-4d24-a42e-2eb8956e8de1)
# As: root
# Expect: Account or access changed with sudo
sudo sh -c "echo Defaults "'!'"tty_tickets >> /etc/sudoers"
sudo visudo -c -f /etc/sudoers
