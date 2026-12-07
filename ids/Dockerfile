# OT-Lab IDS sensor: Suricata 7 sniffing the four zone "switches" (Linux bridges)
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends suricata tcpdump iproute2 procps jq \
 && rm -rf /var/lib/apt/lists/*
COPY suricata.yaml /etc/suricata/otlab.yaml
COPY rules/ /etc/suricata/otlab-rules/
COPY entrypoint.sh /usr/local/bin/ids-entrypoint
RUN chmod 755 /usr/local/bin/ids-entrypoint
ENTRYPOINT ["ids-entrypoint"]
