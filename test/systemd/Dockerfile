# A host with real systemd, journald, rsyslog and sshd, for the tests of the agent and
# of syslog.
FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && apt-get install --yes --no-install-recommends systemd rsyslog rsyslog-openssl sudo openssh-server openssh-client sshpass cron \
 && rm -rf /var/lib/apt/lists/* \
 # The kernel's log belongs to the machine that runs the container.
 && sed -i '/imklog/d' /etc/rsyslog.conf \
 && mkdir -p /etc/systemd/journald.conf.d && printf '[Journal]\nReadKMsg=no\nRateLimitIntervalSec=0\n' > /etc/systemd/journald.conf.d/test.conf \
 # The container uses that machine's network, so sshd must not start by itself.
 && systemctl mask ssh.service ssh.socket
# Docker mounts the control groups read-only, but systemd has to manage its own.
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup && exec /lib/systemd/systemd"]
