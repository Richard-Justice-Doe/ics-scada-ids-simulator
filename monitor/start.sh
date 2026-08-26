#!/bin/sh
set -e
python -u /app/detector.py &
if [ "${ENABLE_DASHBOARD:-1}" = "1" ]; then
  python -u /app/app.py
else
  wait
fi
