# Linux - Stop service using systemctl (42e3a5bd-1e45-427f-aa08-2a65fa29a820)
# As: root
# Expect: nothing
sudo systemctl stop cron
sudo systemctl start cron 2> /dev/null
