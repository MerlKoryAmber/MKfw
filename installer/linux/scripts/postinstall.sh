#!/bin/sh
set -eu
systemctl daemon-reload || true
systemctl enable mkfw-agent.service || true

ENROLL=/etc/mkfw-agent/enroll.json
CONFIGURED=0
if [ -f /etc/mkfw-agent/agent.json ] && grep -q 'ServerUrl.: .https://' /etc/mkfw-agent/agent.json 2>/dev/null; then
  CONFIGURED=1
fi

if [ -f "$ENROLL" ]; then
  if [ "$CONFIGURED" -eq 0 ]; then
  if /opt/mkfw-agent/mkfw-agent configure --enroll-file "$ENROLL" --no-wait; then
      CONFIGURED=1
    else
      logger -t mkfw-agent "configure from enroll.json failed; will retry on service start"
    fi
  fi
  rm -f "$ENROLL"
fi

if [ "$CONFIGURED" -eq 1 ]; then
  systemctl restart mkfw-agent.service || true
fi
exit 0