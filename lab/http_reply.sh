#!/bin/sh
# Minimal HTTP/1.0 responder used by socat in target.sh.
# Reads the request headers first, so the connection closes cleanly
# (unread data would make the kernel send a RST instead of a FIN).
while IFS= read -r line; do
    line=$(printf '%s' "$line" | tr -d '\r')
    [ -z "$line" ] && break
done
printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n'
