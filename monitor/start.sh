#!/bin/sh
# Run the sensor (and optionally the dashboard). If either process dies, exit
# non-zero so Docker's restart policy brings the whole monitor back - a dead
# sensor behind a live-looking dashboard is the worst failure mode for an IDS.
python -u /app/detector.py &
DET=$!
APP=""
if [ "${ENABLE_DASHBOARD:-1}" = "1" ]; then
  python -u /app/app.py &
  APP=$!
fi

trap 'kill $DET $APP 2>/dev/null; exit 0' TERM INT

while kill -0 "$DET" 2>/dev/null && { [ -z "$APP" ] || kill -0 "$APP" 2>/dev/null; }; do
  sleep 5
done

echo "monitor: a child process exited; stopping container so it is restarted" >&2
kill $DET $APP 2>/dev/null
exit 1
