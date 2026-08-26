# ICS Lab Incident Summary

Generated: 2026-08-26T10:47:33Z  
Source log: `/var/log/ics/alerts.jsonl`  
**Lab only — simulated substation, not a real incident.**

## Overview

| Field | Value |
| --- | --- |
| Time range (UTC) | 2026-08-26T10:45:05Z → 2026-08-26T10:45:09Z |
| Total alerts | 4 |
| Alert types | OUT_OF_RANGE (2), UNAUTHORIZED_WRITE (1), FLOOD (1) |
| Severities | HIGH (3), MEDIUM (1) |
| Source IPs | 172.28.0.10, 172.28.0.30 |
| Destination IPs | 172.28.0.10, 172.28.0.30 |
| Affected assets | plc |

## Alert timeline

| Timestamp | Type | Severity | Source | Dest | Details |
| --- | --- | --- | --- | --- | --- |
| 2026-08-26T10:45:05Z | UNAUTHORIZED_WRITE | HIGH | 172.28.0.30 | 172.28.0.10 | Modbus FC06 write from unexpected source 172.28.0.30 (authorized HMI=['172.28.0.20']) to HR0 (bus_voltage_v) value=50000 |
| 2026-08-26T10:45:05Z | OUT_OF_RANGE | HIGH | 172.28.0.30 | 172.28.0.10 | Write injected out-of-range value: HR0 bus_voltage_v=50000V (allowed 13200-13800) |
| 2026-08-26T10:45:05Z | OUT_OF_RANGE | MEDIUM | 172.28.0.10 | 172.28.0.30 | PLC read response contains HR0 bus_voltage_v=50000V (allowed 13200-13800) |
| 2026-08-26T10:45:09Z | FLOOD | HIGH | 172.28.0.30 | 172.28.0.10 | 15 Modbus requests in 2.0s (threshold 15) |

## Notes

These events were generated inside the isolated Docker lab (`ics-lab` 172.28.0.0/24). They do not represent a compromise of real industrial equipment.
