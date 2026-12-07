# OT-Lab application image (build context = repository root).
#   target "app":         field-io, plc, hmi, opcua-gw, historian, soc, scenarios
#   target "workstation": engineering workstation + corporate PC (tools, root shell)
FROM ubuntu:24.04 AS app
ARG DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/opt/venv/bin:$PATH PYTHONPATH=/opt/otlab
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv iproute2 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY apps/requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv && pip install --no-cache-dir -r /tmp/requirements.txt
RUN useradd --system --uid 10001 --home-dir /var/lib/otlab --shell /usr/sbin/nologin otlab \
 && mkdir -p /var/lib/otlab /etc/otlab/plc && chown otlab:otlab /var/lib/otlab
COPY apps/otlab /opt/otlab/otlab
COPY plc/program.py /etc/otlab/plc/program.py
COPY config/assets.json /etc/otlab/assets.json
COPY apps/entrypoint.sh /usr/local/bin/otlab-entry
RUN chmod 755 /usr/local/bin/otlab-entry && python3 -m compileall -q /opt/otlab
ENTRYPOINT ["otlab-entry"]

FROM app AS workstation
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump tshark mbpoll curl jq nano less iputils-ping \
      netcat-openbsd procps bash-completion socat \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pymodbus==3.16.3
COPY apps/workstation/ /usr/local/bin/
RUN chmod 755 /usr/local/bin/plc-tags /usr/local/bin/lab-change-scenario /usr/local/bin/lab-foothold \
 && printf '%s\n' 'PS1="\[\e[1;33m\]\h\[\e[0m\]:\w# "' 'cat /etc/motd' >> /root/.bashrc
COPY apps/workstation/motd /etc/motd
CMD ["workstation"]
