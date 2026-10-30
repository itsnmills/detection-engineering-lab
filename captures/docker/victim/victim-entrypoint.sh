#!/bin/sh
# No init system: start rsyslogd (creates /dev/log) then sshd in the foreground.
set -eu

mkdir -p /run/sshd

if [ "${RSYSLOG_MODE:-default}" = "traditional" ]; then
    cp /opt/detlab/10-traditional.conf /etc/rsyslog.d/10-detlab-traditional.conf
fi

rm -f /dev/log
rsyslogd

exec /usr/sbin/sshd -D
