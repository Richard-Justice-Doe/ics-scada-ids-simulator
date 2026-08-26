"""
Shared constants for the isolated ICS/SCADA lab.

These values describe the Docker Compose network only.
They must not be pointed at real industrial equipment.
"""

from __future__ import annotations

# --- Lab network (see docker-compose.yml) ---
LAB_SUBNET = "172.28.0.0/24"
PLC_IP = "172.28.0.10"
HMI_IP = "172.28.0.20"
ATTACKER_IP = "172.28.0.30"
PLC_PORT = 502
MODBUS_SLAVE_ID = 1

# HMI is the only authorized Modbus client in this lab.
AUTHORIZED_CLIENT_IPS = frozenset({HMI_IP})

# Holding-register map for a 13.8 kV distribution-bus simulation.
# Addresses are 0-based as used by pymodbus.
REGISTERS = {
    0: {
        "name": "bus_voltage_v",
        "description": "Bus voltage",
        "unit": "V",
        "min": 13200,
        "max": 13800,
        "nominal": 13500,
    },
    1: {
        "name": "line_current_a",
        "description": "Line current",
        "unit": "A",
        "min": 40,
        "max": 180,
        "nominal": 95,
    },
    2: {
        "name": "frequency_centihz",
        "description": "Grid frequency (centi-Hz)",
        "unit": "cHz",
        "min": 5950,
        "max": 6050,
        "nominal": 6000,
    },
    3: {
        "name": "breaker_closed",
        "description": "Feeder breaker (1=closed, 0=open)",
        "unit": "bool",
        "min": 1,
        "max": 1,
        "nominal": 1,
    },
}

REGISTER_COUNT = 4

# Detector thresholds
FLOOD_WINDOW_SECONDS = 2.0
FLOOD_REQUEST_THRESHOLD = 15  # requests from one source inside the window
ALERT_LOG_PATH = "/var/log/ics/alerts.jsonl"
PLC_LOG_PATH = "/var/log/ics/plc.log"
HMI_LOG_PATH = "/var/log/ics/hmi.log"
ATTACKER_LOG_PATH = "/var/log/ics/attacker.log"
DASHBOARD_PORT = 8080
