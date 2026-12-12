#!/bin/sh
# Generates one labelled traffic scenario inside the isolated lab network
# and records ground truth (what was done, by whom, to whom, and when) in
# /out/ground_truth.tsv.
#
# Usage: sh /lab/scenario.sh <phase>
#   lab1 phases: normal burst transfer scan
#   lab2 phases: see the case statement below and lab/lab2-plan.md
#
# Only ever point this at lab hosts (172.30.0.100, 172.30.0.50) on the
# isolated Docker network. Never use it against networks you don't own.
#
# Categories written to ground truth:
#   positive   the behaviour a rule is meant to flag
#   near_miss  the same behaviour, deliberately just below a proposed threshold
#   slow       the behaviour, but spread out below the rule's rate (expected miss)
#   benign     normal activity that is not the targeted behaviour
set -eu

TARGET=172.30.0.100       # lab "external" server
FILESERVER=172.30.0.50    # lab internal file server
RATE=100M                 # iperf3 bitrate cap, so the capture can keep up
COOLDOWN=${COOLDOWN:-70}  # longer than the 60 s port-scan and 10 s burst windows
PHASE=${1:-}
SRC=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
GT=/out/ground_truth.tsv

[ -f "$GT" ] || printf 'phase\tsource\tstart_epoch\tend_epoch\tdetail\ttarget\tcategory\n' > "$GT"

DST=$TARGET
START=$(date -u +%s)
case "$PHASE" in
    normal)
        CATEGORY=benign
        for i in 1 2 3 4 5; do
            curl -s -o /dev/null --max-time 5 "http://$TARGET:8080/"
            sleep 3
        done
        DETAIL="5 HTTP requests to $TARGET:8080, 3 s apart"
        ;;
    burst)
        CATEGORY=positive
        for i in $(seq 1 150); do
            curl -s -o /dev/null --max-time 2 "http://$TARGET:8080/" || true
        done
        DETAIL="150 sequential HTTP requests to $TARGET:8080"
        ;;
    burst_near)
        CATEGORY=near_miss
        for i in $(seq 1 90); do
            curl -s -o /dev/null --max-time 2 "http://$TARGET:8080/" || true
        done
        DETAIL="90 sequential HTTP requests to $TARGET:8080"
        ;;
    polling)
        CATEGORY=benign
        for i in $(seq 1 400); do
            curl -s -o /dev/null --max-time 2 "http://$TARGET:8080/health" || true
            sleep 0.05
        done
        DETAIL="400 HTTP health-check requests to $TARGET:8080, 0.05 s pause between"
        ;;
    transfer)
        CATEGORY=positive
        iperf3 -c "$TARGET" -n 50M > /dev/null
        DETAIL="iperf3 upload of 50 MiB to $TARGET:5201 (lab1, no rate cap)"
        ;;
    upload)
        CATEGORY=positive
        iperf3 -c "$TARGET" -n 60M -b "$RATE" > /dev/null
        DETAIL="iperf3 upload of 60 MiB (62914560 B) to $TARGET:5201 at $RATE"
        ;;
    download)
        CATEGORY=benign
        iperf3 -c "$TARGET" -R -n 60M -b "$RATE" > /dev/null
        DETAIL="iperf3 download (-R) of 60 MiB from $TARGET:5201 at $RATE: inbound data"
        ;;
    internal_copy)
        CATEGORY=benign
        DST=$FILESERVER
        iperf3 -c "$FILESERVER" -n 60M -b "$RATE" > /dev/null
        DETAIL="iperf3 upload of 60 MiB to internal $FILESERVER:5201 at $RATE"
        ;;
    upload_near)
        CATEGORY=near_miss
        iperf3 -c "$TARGET" -n 40M -b "$RATE" > /dev/null
        DETAIL="iperf3 upload of 40 MiB (41943040 B) to $TARGET:5201 at $RATE"
        ;;
    upload_split)
        CATEGORY=positive
        for i in 1 2 3 4 5; do
            iperf3 -c "$TARGET" -n 12M -b "$RATE" > /dev/null
            if [ "$i" -lt 5 ]; then sleep 20; fi
        done
        DETAIL="5 iperf3 uploads of 12 MiB (62914560 B total) to $TARGET:5201, 20 s apart"
        ;;
    external_pull)
        # Run on the "external" target: it downloads from the internal file
        # server, so the internal host is the responder that sends the data.
        CATEGORY=positive
        DST=$FILESERVER
        iperf3 -c "$FILESERVER" -R -n 60M -b "$RATE" > /dev/null
        DETAIL="external $SRC downloads 60 MiB from internal $FILESERVER:5201 (-R) at $RATE"
        ;;
    scan)
        CATEGORY=positive
        nmap -sT -Pn -n -p 1-1024 "$TARGET"
        DETAIL="nmap -sT -Pn -n -p 1-1024 $TARGET"
        ;;
    scan_small)
        CATEGORY=near_miss
        nmap -sT -Pn -n -p 1-80 "$TARGET"
        DETAIL="nmap -sT -Pn -n -p 1-80 $TARGET"
        ;;
    scan_slow)
        CATEGORY=slow
        nmap -sT -Pn -n -p 1-200 --scan-delay 1s "$TARGET"
        DETAIL="nmap -sT -Pn -n -p 1-200 --scan-delay 1s $TARGET"
        ;;
    *)
        echo "unknown phase '$PHASE'; see lab/lab2-plan.md" >&2
        exit 2
        ;;
esac
END=$(date -u +%s)

printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$PHASE" "$SRC" "$START" "$END" "$DETAIL" "$DST" "$CATEGORY" >> "$GT"
echo "recorded: $PHASE ($CATEGORY) from $SRC to $DST ($START -> $END)"

# Quiet gap so scenarios land in separate time windows.
echo "cooling down $COOLDOWN s..."
sleep "$COOLDOWN"
echo "done"
