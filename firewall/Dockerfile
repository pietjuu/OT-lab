# OT-Lab zone firewall: the only path between the Purdue zones (like a real
# industrial firewall placed between switches). iptables + ulogd2 for JSON logs.
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables ulogd2 ulogd2-json iproute2 conntrack tcpdump procps iputils-ping \
 && rm -rf /var/lib/apt/lists/*
COPY lib.sh /usr/local/lib/otlab-fw.sh
COPY entrypoint.sh /usr/local/bin/fw-entrypoint
COPY fw-status /usr/local/bin/fw-status
COPY policy.sh /etc/otlab/firewall/policy.sh
RUN chmod 755 /usr/local/bin/fw-entrypoint /usr/local/bin/fw-status
ENTRYPOINT ["fw-entrypoint"]
