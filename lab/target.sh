#!/bin/sh
# Lab target ("external server", 172.30.0.100).
# Runs an iperf3 server on 5201 for the transfer scenario and a tiny
# HTTP responder on 8080 for the normal and burst scenarios.
set -eu
iperf3 -s -D
echo "target ready: iperf3 on 5201, http on 8080"
exec socat TCP-LISTEN:8080,fork,reuseaddr EXEC:'sh /lab/http_reply.sh'
