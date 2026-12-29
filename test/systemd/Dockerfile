# A host with real systemd and rsyslog, for TestAgentUnderSystemd and TestSyslog.
FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && apt-get install --yes --no-install-recommends systemd rsyslog rsyslog-openssl sudo \
 && rm -rf /var/lib/apt/lists/* \
 # The kernel's log belongs to the machine that runs the container.
 && sed -i '/imklog/d' /etc/rsyslog.conf
# Docker mounts the control groups read-only, but systemd has to manage its own.
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup && exec /lib/systemd/systemd"]
