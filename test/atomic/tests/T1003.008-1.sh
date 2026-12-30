# Access /etc/shadow (Local) (3723ab77-c546-403c-8fb4-bb577033b235)
# As: root
# Expect: Password hashes read with sudo
sudo cat /etc/shadow > /tmp/T1003.008.txt
cat /tmp/T1003.008.txt
rm -f /tmp/T1003.008.txt
