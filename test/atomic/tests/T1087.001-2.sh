# View sudoers access (fed9be70-0186-4bde-9f8a-20945f9370c2)
# As: root
# Expect: Account or access changed with sudo
if [ -f /etc/sudoers ]; then sudo cat /etc/sudoers > /tmp/T1087.001.txt; fi;
if [ -f /usr/local/etc/sudoers ]; then sudo cat /usr/local/etc/sudoers > /tmp/T1087.001.txt; fi;
cat /tmp/T1087.001.txt
rm -f /tmp/T1087.001.txt
