#!/usr/bin/env bash
# Usage: ./bench_pairing.sh <ssid> <password> <runs> [chip-tool path]
set -u
export LC_ALL=C   # dot decimal for EPOCHREALTIME
SSID=${1:?ssid}; PASS=${2:?password}; RUNS=${3:?runs}
CHIP_TOOL=${4:-./out/chiptool_k2d2/chip-tool}
NODE_ID=1 PASSCODE=20202021 DISCRIMINATOR=3840   # lighting-app defaults
RUN_ID=bench_$(date +%Y%m%d_%H%M%S)
LOG=$RUN_ID.log
mkdir -p "$RUN_ID"   # per-run chip-tool logs: $RUN_ID/chiptool_run<i>.log
ok=0
# Safeguard: BlueZ's default LE supervision timeout is 420 ms; PQC dispatches + Wi-Fi coex on the ESP32
# can exceed that (HCI 0x08 drops). debugfs is blocked by Secure Boot lockdown, so BlueZ sets it from
# /etc/bluetooth/main.conf ([LE] ConnectionSupervisionTimeout=600, units of 10 ms = 6 s).
grep -q '^ConnectionSupervisionTimeout=600' /etc/bluetooth/main.conf \
  || echo "warning: BLE supervision timeout is BlueZ's 420 ms; set [LE] ConnectionSupervisionTimeout=600 in /etc/bluetooth/main.conf and restart bluetooth" >&2
for i in $(seq 1 "$RUNS"); do
  rm -rf /tmp/chip_tool_*
  start=$EPOCHREALTIME
  "$CHIP_TOOL" pairing ble-wifi "$NODE_ID" "$SSID" "$PASS" "$PASSCODE" "$DISCRIMINATOR" > "$RUN_ID/chiptool_run$i.log" 2>&1
  rc=$?
  dur=$(awk "BEGIN{print $EPOCHREALTIME - $start}")
  if [ $rc -eq 0 ]; then ok=$((ok+1)); s=SUCCESS; else s=FAIL; fi
  echo "run $i/$RUNS status=$rc $s duration=${dur}s" | tee -a "$LOG"
  # remove fabric so the device re-opens commissioning for the next run
  #[ $rc -eq 0 ] && "$CHIP_TOOL" pairing unpair "$NODE_ID" >/dev/null 2>&1
  sleep 5   # ponytail: fixed wait for device to re-advertise BLE; tune if runs fail
done
echo "done: $ok/$RUNS successful" | tee -a "$LOG"
