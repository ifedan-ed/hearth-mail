# Hearth Mail server image.
#
# The binary is built beforehand by ci/build-image.sh in the pinned toolchain
# container (ci/builder.Dockerfile), where memory, CPUs and jobs are capped;
# a `docker build` can't be. This file only lays the image out, the same way
# upstream's image does, so the live compose file (user 2000, /etc/hearth-mail,
# /var/lib/hearth-mail, the ports, the health check) works unchanged.
#
# Build context: the directory ci/build-image.sh fills (dist/), holding
# `hearth-mail` (the server binary).

FROM docker.io/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
ARG REVISION=""
LABEL org.opencontainers.image.title="Hearth Mail" \
      org.opencontainers.image.source="https://github.com/ifedan-ed/hearth-mail" \
      org.opencontainers.image.revision="${REVISION}"
RUN export DEBIAN_FRONTEND=noninteractive && \
    apt-get update && \
    apt-get install -yq --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r -g 2000 hearth-mail && \
    useradd -r -u 2000 -g 2000 -s /usr/sbin/nologin -M hearth-mail && \
    mkdir -p /etc/hearth-mail /var/lib/hearth-mail && \
    chown hearth-mail:hearth-mail /etc/hearth-mail /var/lib/hearth-mail
COPY --chmod=0755 hearth-mail /usr/local/bin/hearth-mail
USER hearth-mail
WORKDIR /var/lib/hearth-mail
VOLUME ["/etc/hearth-mail", "/var/lib/hearth-mail"]
EXPOSE 443 25 110 587 465 143 993 995 4190 8080
ENV HEARTH_MAIL_HEALTHCHECK_URL=https://127.0.0.1:443/healthz/live
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsSk -H "X-Forwarded-For: 127.0.0.1" "$HEARTH_MAIL_HEALTHCHECK_URL" || curl -fsS -H "X-Forwarded-For: 127.0.0.1" http://127.0.0.1:8080/healthz/live || exit 1
ENTRYPOINT ["/usr/local/bin/hearth-mail"]
CMD ["--config", "/etc/hearth-mail/config.json"]
