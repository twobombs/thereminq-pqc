# syntax=docker/dockerfile:1.7
# wallfacer/c2-probe: minimal stdlib Python TCP/HTTP probe running as user wf (uid 10001).
ARG BASE_IMAGE=wallfacer/base:latest

FROM ${BASE_IMAGE}
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*

COPY probe.py /probe.py
RUN chmod 0755 /probe.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER wf
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python3", "/probe.py", "--help"]
