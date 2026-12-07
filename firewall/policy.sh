# shellcheck shell=bash disable=SC2034  # sourced by the firewall; FIELD_IO etc. are there for your own conduits
# =============================================================================
# OT-Lab zone firewall policy  (IEC 62443 "zones and conduits")
# -----------------------------------------------------------------------------
# Everything between zones is DENIED and logged, except the conduits below.
# Edit this file, then apply it without restarting anything:
#
#     ./labctl.sh fw-reload        # re-applies this policy
#     ./labctl.sh fw-status        # rules with packet counters
#
#   conduit  <name>  <source>  <destination>  <tcp|udp|icmp>  [port]
#
# Zones: L1 control 10.10.1.0/24 | L2 supervisory 10.10.2.0/24
#        L3 operations 10.10.3.0/24 | L4 enterprise 10.10.4.0/24
# =============================================================================

PLC=10.10.1.10
FIELD_IO=10.10.1.20
HMI=10.10.2.10
EWS=10.10.2.20
OPCUA_GW=10.10.2.30
HISTORIAN=10.10.3.10
ENTERPRISE=10.10.4.0/24
CONTROL=10.10.1.0/24

# --- L2 -> L1: supervisory to control ---------------------------------------
conduit C1-HMI-to-PLC        $HMI        $PLC        tcp 502
conduit C2-GW-to-PLC         $OPCUA_GW   $PLC        tcp 502
conduit C3-EWS-to-PLC        $EWS        $PLC        tcp 502
conduit C3b-EWS-ping-L1      $EWS        $CONTROL    icmp
# OpenPLC profile only: engineering web UI of the PLC. Your browser reaches it
# through the EWS (port 8083 on the Pi is relayed by the EWS = jump host).
conduit C3c-EWS-to-PLC-web   $EWS        $PLC        tcp 8080

# --- L3 -> L2: operations to supervisory (protocol break: OPC UA only) -------
conduit C4-HIST-to-GW        $HISTORIAN  $OPCUA_GW   tcp 4840

# --- L4 -> L3: enterprise users may read the historian web UI ----------------
conduit C5-ENT-to-HIST-web   $ENTERPRISE $HISTORIAN  tcp 8081

# Nothing may cross TWO zone boundaries (L4->L2, L4->L1, L3->L1): the
# default deny at the end of the chain logs and drops it.
