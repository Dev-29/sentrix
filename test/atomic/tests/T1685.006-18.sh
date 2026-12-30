# Delete system journal logs via rm and journalctl utilities (ca50dd85-81ff-48ca-92e1-61f119cb1dcf)
# As: root
# Expect: Logging stopped or logs deleted with sudo
sudo rm /var/log/journal/* #physically deletes the journal files, and not just their content
sudo journalctl --vacuum-time=0 #clears the journal while still keeping the journal files in place
