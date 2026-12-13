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
  chmod 600 "$ENROLL" || true
  if [ "$CONFIGURED" -eq 0 ]; then
    if /opt/mkfw-agent/mkfw-agent configure --enroll-file "$ENROLL" --no-wait; then
      CONFIGURED=1
      rm -f "$ENROLL"
    else
      logger -t mkfw-agent "configure from enroll.json failed; file kept (600), retry on service start"
    fi
  else
    rm -f "$ENROLL"
  fi
fi

if [ "$CONFIGURED" -eq 1 ]; then
  systemctl restart mkfw-agent.service || true
else
  systemctl start mkfw-agent.service || true
fi
exit 0
