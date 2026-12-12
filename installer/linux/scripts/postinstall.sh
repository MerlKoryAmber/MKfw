#!/bin/sh
set -eu
systemctl daemon-reload || true
systemctl enable mkfw-agent.service || true
# Старт — только после configure (непустой ServerUrl).
if [ -f /etc/mkfw-agent/agent.json ] && grep -q 'ServerUrl.: .https://' /etc/mkfw-agent/agent.json 2>/dev/null; then
  systemctl restart mkfw-agent.service || true
fi
exit 0
