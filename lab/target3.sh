#!/bin/sh
# lab3 target ("external server", 172.30.0.100): byte sink on 9000 for the
# upload phases, the same tiny HTTP responder on 8080 as lab2.
# target.sh stays unchanged for lab2.
set -eu
socat -u TCP-LISTEN:9000,fork,reuseaddr EXEC:'sh /lab/sink.sh' &
echo "target ready: sink on 9000, http on 8080"
exec socat TCP-LISTEN:8080,fork,reuseaddr EXEC:'sh /lab/http_reply.sh'
