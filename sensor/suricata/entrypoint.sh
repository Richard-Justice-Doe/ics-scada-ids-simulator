#!/bin/sh
# Suricata sensor entrypoint: refresh ET Open rules (if online), enable the
# ICS app-layer parsers, and load the local ICS rules on top.
set -eu

: "${SENSOR_IFACE:?set SENSOR_IFACE to the SPAN/TAP capture interface}"
: "${SENSOR_HOME_NET:?set SENSOR_HOME_NET, e.g. [10.20.30.0/24]}"
: "${SENSOR_ICS_WRITERS:?set SENSOR_ICS_WRITERS, e.g. [10.20.30.5,10.20.30.6]}"

if [ "${SURICATA_UPDATE:-1}" = "1" ]; then
  # OT sensors are often offline: fall back to the last cached ruleset.
  suricata-update --no-test || echo "suricata-update failed; using cached rules" >&2
fi

chown -R suricata:suricata /var/log/suricata /var/lib/suricata 2>/dev/null || true

exec suricata -i "$SENSOR_IFACE" \
  --user suricata --group suricata \
  --set "vars.address-groups.HOME_NET=$SENSOR_HOME_NET" \
  --set "vars.address-groups.ICS_WRITERS=$SENSOR_ICS_WRITERS" \
  --set app-layer.protocols.modbus.enabled=yes \
  --set app-layer.protocols.dnp3.enabled=yes \
  -s /etc/suricata/ics-local.rules
