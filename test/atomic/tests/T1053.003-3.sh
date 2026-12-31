# Cron - Add script to /etc/cron.d folder (078e69eb-d9fb-450e-b9d0-2e118217c846)
# As: root
# Expect: Cron jobs, services, accounts or SSH access changed
echo "echo '*/5     *       *       *       *       root    echo "Hello from Atomic Red Team"' > /tmp/atomic.log" > /etc/cron.d/persistevil
rm /etc/cron.d/persistevil -f
