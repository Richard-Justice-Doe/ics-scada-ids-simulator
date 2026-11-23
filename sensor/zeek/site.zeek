# Sensor policy: load installed packages (ICSNPP parsers) and write JSON logs
# so Wazuh / Elastic / Splunk can ingest them without custom parsing.
@load packages
@load policy/tuning/json-logs

# SPAN ports usually carry NIC-offloaded (invalid) checksums.
redef ignore_checksums = T;
