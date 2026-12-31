# Modify SSH Authorized Keys (342cc723-127c-4d3a-8292-9c0c6b4ecadc)
# As: user
# Expect: Cron jobs, services, accounts or SSH access changed
if [ -f ~/.ssh/authorized_keys ]; then ssh_authorized_keys=$(cat ~/.ssh/authorized_keys); echo "$ssh_authorized_keys" > ~/.ssh/authorized_keys; fi;
unset ssh_authorized_keys
