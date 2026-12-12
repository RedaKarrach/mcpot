# Small Alpine image for the agent-trap lab: socat for the port forwarder, and
# nmap and hydra for the scripted-attacker baseline. Runs as an unprivileged
# user; nmap therefore does connect scans (-sT), which is all the lab needs.
FROM alpine:3.25
RUN apk add --no-cache nmap nmap-scripts hydra socat curl \
    && adduser -D -H -u 10002 lab
COPY wordlists /wordlists
USER 10002
