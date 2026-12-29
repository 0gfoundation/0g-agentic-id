ARG BASE
FROM ${BASE} AS layers
ARG SEALED
ARG HARNESS
ARG ARTIFACTS=https://github.com/0gfoundation/0g-agentic-id/releases/download/artifacts
COPY images/harness/smoke.mjs /tmp/smoke.mjs
RUN set -eu; \
    install -d -m 0700 /var/lib/loader /var/lib/loader/sealed; \
    curl -fsSL "$ARTIFACTS/$SEALED" -o "/var/lib/loader/sealed/$SEALED"; \
    echo "$SEALED  /var/lib/loader/sealed/$SEALED" | sha256sum -c -; \
    chmod 0500 "/var/lib/loader/sealed/$SEALED"; \
    curl -fsSL "$ARTIFACTS/$HARNESS" -o /tmp/harness.tgz; \
    echo "$HARNESS  /tmp/harness.tgz" | sha256sum -c -; \
    install -d -m 0755 "/opt/0g-harness/$HARNESS"; \
    tar -xzf /tmp/harness.tgz -C "/opt/0g-harness/$HARNESS" --no-same-owner --no-same-permissions; \
    chmod -R u=rwX,go=rX "/opt/0g-harness/$HARNESS"; \
    install -d -m 0755 /opt/0g-harness-cache; \
    install -d -o agent -g agent -m 0700 "/opt/0g-harness-cache/$HARNESS" /tmp/agent; \
    for run in first second; do \
      setpriv --reuid=agent --regid=agent --clear-groups env HOME=/tmp/agent TMPDIR=/tmp/agent \
        NODE_COMPILE_CACHE="/opt/0g-harness-cache/$HARNESS" node /tmp/smoke.mjs "/opt/0g-harness/$HARNESS"; \
    done; \
    chown -R root:root "/opt/0g-harness-cache/$HARNESS"; \
    chmod -R u=rwX,go=rX "/opt/0g-harness-cache/$HARNESS"; \
    test -n "$(find "/opt/0g-harness-cache/$HARNESS" -type f -print -quit)"; \
    test -z "$(find /opt/0g-harness /opt/0g-harness-cache /var/lib/loader ! -user root -print -quit)"; \
    test -z "$(find /opt/0g-harness /opt/0g-harness-cache /var/lib/loader ! -type l -perm /022 -print -quit)"

FROM ${BASE}
COPY images/harness/browser/src /usr/local/lib/sealed-browser-mcp/src
RUN chown -R root:root /usr/local/lib/sealed-browser-mcp/src \
 && chmod -R u=rwX,go=rX /usr/local/lib/sealed-browser-mcp/src \
 && chmod 0755 /usr/local/lib/sealed-browser-mcp/src/main.mjs
COPY --from=layers /var/lib/loader /var/lib/loader
COPY --from=layers /opt/0g-harness /opt/0g-harness
COPY --from=layers /opt/0g-harness-cache /opt/0g-harness-cache
