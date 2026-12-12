#!/bin/sh
# One upload connection on the lab3 target: count the bytes received and log
# them, as a receiver-side cross-check of Zeek's orig_bytes.
# socat sets SOCAT_PEERADDR for the child process.
n=$(wc -c | tr -d ' ')
printf '%s\t%s\t%s\n' "$(date -u +%s)" "${SOCAT_PEERADDR:-?}" "$n" >> /out/sink_bytes.tsv
