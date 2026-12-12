#!/bin/sh
# lab3 capture phases (milestone 6D). Same ground-truth format as scenario.sh,
# which stays unchanged so lab2 remains reproducible.
#
# Usage: sh /lab/scenario3.sh <phase>
#   phases: normal burst_near burst polling upload_near upload_split
#
# Only ever point this at the lab target (172.30.0.100) on the isolated
# Docker network. Never use it against networks you don't own.
set -eu

TARGET=172.30.0.100       # lab "external" server
SINK_PORT=9000            # byte sink on the target (lab/sink.sh)
COOLDOWN=${COOLDOWN:-70}  # longer than every burst window; sources differ per phase
PHASE=${1:-}
SRC=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
GT=/out/ground_truth.tsv

# Sends exactly $1 x 1,000,000 bytes over ONE TCP connection to the sink.
# The 0.08 s pause per chunk caps the rate near 100 Mbit/s, as in lab2.
# Replaces iperf3: lab2's capped iperf3 runs sent 1.19375x the requested size.
send_chunks() {
    n=0
    while [ "$n" -lt "$1" ]; do
        head -c 1000000 /dev/zero
        sleep 0.08
        n=$((n + 1))
    done | socat -u - "TCP:$TARGET:$SINK_PORT"
}

[ -f "$GT" ] || printf 'phase\tsource\tstart_epoch\tend_epoch\tdetail\ttarget\tcategory\n' > "$GT"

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
    burst_near)
        CATEGORY=near_miss
        for i in $(seq 1 108); do
            curl -s -o /dev/null --max-time 2 "http://$TARGET:8080/" || true
        done
        DETAIL="108 sequential HTTP requests to $TARGET:8080"
        ;;
    burst)
        CATEGORY=positive
        for i in $(seq 1 150); do
            curl -s -o /dev/null --max-time 2 "http://$TARGET:8080/" || true
        done
        DETAIL="150 sequential HTTP requests to $TARGET:8080"
        ;;
    polling)
        CATEGORY=benign
        for i in $(seq 1 400); do
            curl -s -o /dev/null --max-time 2 "http://$TARGET:8080/health" || true
            sleep 0.035
        done
        DETAIL="400 HTTP health-check requests to $TARGET:8080, 0.035 s pause between"
        ;;
    upload_near)
        CATEGORY=near_miss
        send_chunks 45
        DETAIL="1 TCP stream of 45000000 B to $TARGET:$SINK_PORT"
        ;;
    upload_split)
        CATEGORY=positive
        for i in 1 2 3 4 5; do
            send_chunks 13
            if [ "$i" -lt 5 ]; then sleep 20; fi
        done
        DETAIL="5 TCP streams of 13000000 B (65000000 B total) to $TARGET:$SINK_PORT, 20 s apart"
        ;;
    *)
        echo "unknown phase '$PHASE'; see lab/lab3-run.md" >&2
        exit 2
        ;;
esac
END=$(date -u +%s)

printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$PHASE" "$SRC" "$START" "$END" "$DETAIL" "$TARGET" "$CATEGORY" >> "$GT"
echo "recorded: $PHASE ($CATEGORY) from $SRC to $TARGET ($START -> $END)"

echo "cooling down $COOLDOWN s..."
sleep "$COOLDOWN"
echo "done"
