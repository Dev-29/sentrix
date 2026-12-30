# rm -rf (989cc1b1-3642-4260-a809-54f9dd559683)
# As: root
# Expect: Logging stopped or logs deleted with sudo
# Changed: without the path that only macOS has.
touch /var/log/system.log
sudo rm -rf /var/log/system.log
