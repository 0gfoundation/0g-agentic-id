# Sealed sandbox runtime image — 0g-harness flavour.
#
# Per-framework image: 0g-harness (github.com/0gfoundation/0g-harness)
# composes the DeepSeek Harness (DSH) plugin tree in-process and serves the
# owner's /v1/ surface. The harness itself runs on node.
#
# The image is base and the loader (cmd/loader) only: debian-slim, node,
# python3 (an interpreter hosted MCP services may name; sealed's network
# adapter for it is built into sealed), a browser for the owner's agent
# (Chromium, the Playwright MCP server, TigerVNC and sealed-browser-mcp, which
# the owner turns on in the agent's settings), ca-certificates (chain RPC + 0G storage +
# router TLS), git and procps (the adapter's orphan sweep), poppler-utils
# (pdftotext, for uploaded PDFs), 0g-storage-client, and /loader. It carries no sealed program and no harness package
# (sealed/LAYERS.md §2): the loader reads the trust registry's sealed list on
# chain, downloads the version to run from the official `artifacts` release,
# checks that it hashes to its listed name and runs it; that sealed installs
# the harness package the harness list names the same way, into
# /opt/0g-harness/<sha256>/ (root's, read-only to the agent). The sealed
# program is also the launcher that confines each hosted service process (it
# runs its own executable in launcher mode, internal/servicesandbox), so a
# sealed version always runs with its own launcher. The image hash covers base
# and the loader; what runs on top is what the chain lists.
#
# This file builds both of them too. The sealed program (stage 2) and the
# harness package (stage 3) are exported, put on the `artifacts` release
# (each asset named by its sha256) and listed on the trust registry's sealed
# and harness lists:
#
#   cd sealed && docker buildx build --pull --target bootstrap-builder --output type=tar,dest=- -f images/harness/Dockerfile . | tar -xOf - app/bootstrap > sealed
#   cd sealed && docker buildx build --pull --target harness-package --build-arg HARNESS_REF=… --output type=tar,dest=- -f images/harness/Dockerfile . | tar -xOf - out/0g-harness.tgz > 0g-harness.tgz
#
# The builds print the sha256 of each ("sealed program sha256", "0g-harness
# package sha256"); check that the exported file hashes to it. A new sealed
# or harness version needs no new image: build it with the same command
# (HARNESS_REF naming the harness commit, whose version must pass the
# whitelist check below), publish it and list its hash. Agents take it by
# the version rule (sealed/LAYERS.md §3.1, §5.3): the owner's pick, or the
# newest listed one for a new container or once the running version is
# delisted. HARNESS_REF in this file names the version built by default.
#
# The composition is authored in the harness's code — NOT in a cordis.yml /
# profile / bundle the agent can reach — so it rides the package hash and an
# agent editing $DSH_HOME cannot change what mounts next boot.
#
# Build context = sealed/ (for the loader's COPY):
#
#   cd sealed && docker build -t 0g-sealed-harness:0.1.0 -f images/harness/Dockerfile .
#
# Release checklist:
#   1. Before any container of a new image boots, a sealed program and a
#      harness package that run on it are on the `artifacts` release and on
#      the trust registry's sealed and harness lists. A container whose loader
#      finds no listed sealed it can run, or whose sealed finds no listed
#      harness package, runs nothing and waits for a listing.
#   2. The image hash is on the trust registry's image list, or the attestor
#      destroys the container right after provision.
#   3. A base on another node version (NODE_VERSION, both stages) needs
#      harness packages built on it (stage 3): the package's native modules
#      run only on the node they were built for. List them before its image
#      boots; a listed package that does not start on a base is recorded as
#      failed in that container, and the next listed one starts.
#   4. The listed sealed carries the hosted-service launcher (it runs itself
#      in launcher mode; this image has no separate launcher). A sealed built
#      before that runs here without hosted programs, which report isolation
#      unavailable: delist those versions once one with the launcher is
#      listed.
# Hashes are listed through the registry's owner, the environment's Timelock:
# a scheduled operation that takes effect after its delay (one day on
# mainnet, none on testnet and dev); delisting is immediate, by the owner or
# the guardian. The image runs only on a chain whose AgenticID (1.4.0 or
# later) names its trust registry. The container does not check that the
# agent's framework matches the image: an 0g-harness agent booted on an image
# without the harness fails at framework start. The SDK picks the image by
# the agent's framework from the attestor's GET /config frameworks[]
# (ATTESTOR_FRAMEWORKS).

# Stage 1 — 0g-storage-client (used by sealed to download 0G Storage v1
# intelligent data; uploads run inside the sealed program, through the same
# client's Go SDK or the v2 SDK). The CLI is `go install`ed at
# STORAGE_CLIENT_VERSION (module checksums verified against the Go checksum
# database), which must equal the 0g-storage-client version sealed's go.mod
# requires (TestDockerfile_StorageClientMatchesGoMod), so the image's CLI and
# the sealed built from the same tree agree. The stage reads no go.mod, so it
# builds on its own Go while sealed builds on another. The image keeps its
# CLI while sealed versions change on top of it: a sealed version that needs
# another CLI needs a new image. A `replace` of the module in go.mod would
# split them (this would install upstream's CLI while sealed links the
# replacement); TestGoMod_DoesNotReplaceStorageClient refuses one.
FROM golang:1.24-alpine AS storage-builder
ARG STORAGE_CLIENT_VERSION=v1.4.4-testnet.0.20260825201704-bb5675461a96
RUN CGO_ENABLED=0 GOBIN=/out go install -ldflags="-s -w" "github.com/0gfoundation/0g-storage-client@${STORAGE_CLIENT_VERSION}"

# Stage 2 — the sealed program and the loader. Only the loader goes into the
# image; the sealed program is exported and published (see the top of this
# file), and the loader downloads it by hash.
FROM golang:1.25-alpine AS bootstrap-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY internal/ ./internal/
COPY cmd/ ./cmd/
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o bootstrap . \
 && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o loader ./cmd/loader \
 && echo "sealed program sha256 $(sha256sum bootstrap | cut -d' ' -f1)"

# Stage 3 — the 0g-harness official version package, built on the runtime's
# own base and node: node-pty (pulled in by bash-local → subprocess-local) is
# a native module, so the package runs only on the node it was built for
# (NODE_VERSION here and in the runtime stage must match). The image does not
# carry it: it is exported and published (see the top of this file), and
# sealed installs it by hash.
#
# 0g-harness is unpacked and its whole DSH plugin tree installed in its own
# directory (npm ci there), locked exactly, with integrity hashes, by its
# npm-shrinkwrap.json; it resolves its @deepseek-ai/* imports from its own
# node_modules. Installed there and not as a dependency (npm install -g),
# because npm applies a package's `overrides` only where it is the root: as a
# dependency the tree got other versions than the repository's tests run on,
# and one copy of a library per DSH package. HARNESS_REF names one exact build:
# the source archive of one repository commit, over https (a git URL to GitHub
# makes npm reach for ssh, which the image does not have), or a published
# version (@0gfoundation/0g-harness@<version>).
#
# The build then checks the one thing the package must agree on with the
# sealed binary: its 0g-harness version is the last entry whitelist.go records
# (whitelistMax, the version the agent doc names). A mismatch fails the build,
# not a boot.
#
# Of node_modules it leaves out what nothing reads at run time: type
# declarations, source maps, sources in C and TypeScript, the prebuilt modules
# of other systems, and (slim.mjs) every file that neither the harness nor a DSH
# package can load. slim.mjs follows each import, require and
# new URL(…, import.meta.url) from the harness's own files and from every
# @deepseek-ai/* package, which skill plugins may import too. The libraries that
# package.json names (viem, zod, MCP, x402) keep every public entry, because the
# programs an agent publishes load them from here (HARNESS_RUNTIME_ROOT). Of such
# a library's two module forms the ES one stays, and require gets it too;
# entries.mjs loads each entry both ways. Packages that load native modules by a
# computed name stay whole, and so do licences. slim.mjs prints what it kept,
# each load it could not follow and each name that is not there. An agent's disk
# is packed when it has been stopped for an hour and unpacked at the next start,
# which takes longer the more files there are. smoke.mjs then starts the harness
# from what is left, as a user who can change none of it, against no model, until
# it takes messages.
#
# The package is the installed directory as a deterministic tar (names
# sorted, owner 0, mtime 0, hard links stored as files, gzip without a
# timestamp). It may hold only directories, regular files and links that stay
# inside it, which is all sealed unpacks (internal/layers); anything else
# fails the build.
FROM debian:13-slim AS harness-package
ARG NODE_VERSION=24.22.3
ARG HARNESS_REF=https://codeload.github.com/0gfoundation/0g-harness/tar.gz/1fe53a4efd4988c4c135662d52037c4fa8768828
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl xz-utils python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
      -o /tmp/node.tar.xz \
 && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner \
 && rm /tmp/node.tar.xz
COPY internal/framework/harness/whitelist.go /tmp/harness-whitelist.go
COPY images/harness/smoke.mjs images/harness/slim.mjs images/harness/entries.mjs /tmp/
RUN H=/usr/local/lib/node_modules/@0gfoundation/0g-harness \
 && mkdir -p "$H" /tmp/pack \
 && (cd /tmp/pack && npm pack --silent "${HARNESS_REF}" && tar -xzf ./*.tgz -C "$H" --strip-components=1 --no-same-owner) \
 && (cd "$H" && npm ci --omit=dev --no-fund --no-audit) \
 && rm -rf /tmp/pack "$H/node_modules/.package-lock.json" \
 && test -f "$H/bin/0g-harness.mjs" \
 && GOT="$(node -p "require('$H/package.json').version")" \
 && WANT="$(sed -n '/supportedVersions = \[\]string{/,/^}/p' /tmp/harness-whitelist.go | grep -oE '"[^"]+"' | tail -1 | tr -d '"')" \
 && if [ -z "$WANT" ] || [ "$GOT" != "$WANT" ]; then echo "installed 0g-harness $GOT but whitelist.go records $WANT" >&2; exit 1; fi \
 && echo "packaging 0g-harness $GOT with DSH $(node -p "require('$H/node_modules/@deepseek-ai/dsh-agent/package.json').version")" \
 && find "$H/node_modules" -type d \( -path '*/prebuilds/win32*' -o -path '*/prebuilds/darwin*' \) -prune -exec rm -rf {} + \
 && find "$H/node_modules" -type f \( -name '*.map' -o -name '*.ts' -o -name '*.mts' -o -name '*.cts' -o -name '*.tsx' -o -name '*.flow' -o -name '*.pdb' -o -name '*.exe' -o -name '*.cc' -o -name '*.c' -o -name '*.h' \) -delete \
 && find "$H/node_modules" -type d -empty -delete \
 && node --no-warnings --expose-internals --experimental-import-meta-resolve /tmp/slim.mjs "$H" \
 && echo "the package holds $(find "$H" -type f | wc -l) files, $(du -sm "$H" | cut -f1) MB" \
 && node --no-warnings --experimental-import-meta-resolve /tmp/entries.mjs "$H" \
 && install -d -o nobody -g nogroup -m 0700 /tmp/smoke \
 && setpriv --reuid=nobody --regid=nogroup --clear-groups env HOME=/tmp/smoke TMPDIR=/tmp/smoke node /tmp/smoke.mjs "$H" \
 && if [ -n "$(find "$H" ! -type d ! -type f ! -type l)" ]; then echo "the package holds an entry that is not a directory, file or link" >&2; exit 1; fi \
 && if [ -n "$(find "$H" -type l -lname '/*')" ]; then echo "the package holds a link with an absolute target" >&2; exit 1; fi \
 && (cd "$H" && find . -type l | while read -r l; do r="$(realpath -m --relative-to=. "$(dirname "$l")/$(readlink "$l")")"; case "$r" in ..|../*) echo "link $l leaves the package" >&2; exit 1;; esac; done) \
 && mkdir -p /out \
 && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --hard-dereference --format=gnu -C "$H" -cf - . | gzip -n -9 > /out/0g-harness.tgz \
 && echo "0g-harness package sha256 $(sha256sum /out/0g-harness.tgz | cut -d' ' -f1)"

# Stage 4 — runtime.
FROM debian:13-slim

# poppler-utils: pdftotext and pdfinfo, so the agent reads the PDFs its
# owner uploads (POST /v1/files lands them in the file inbox ~/inbox).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git curl procps xz-utils python3 poppler-utils \
 && command -v pdftotext \
 && rm -rf /var/lib/apt/lists/*

# Low-privilege user the framework subprocess runs as (internal/privsep):
# sealed (root, the loader's child) drops the agent process to it so the agent cannot
# read sealed's memory or bootstrap env. Its home is /home/agent, which
# sealed creates at boot (agent:agent 0700, privsep.PrepareAgentHome) and
# which is HOME for everything the agent runs, so its tools' caches and
# config go there. The harness, and every tool process it runs, starts in
# the framework tree (/root/.dsh, DSH's home) instead, so relative paths in
# their output land there, not in /home/agent
# (internal/framework/harness/spawn.go explains why). /root stays root's: sealed makes it root:root 0711 at
# boot (privsep.SecureHome) and hands the agent only its framework tree
# inside it (privsep.OwnTree), linked into /home/agent
# (privsep.LinkAgentHome) so the ~/.<framework> paths keep working. The
# agent cannot create, rename or replace anything directly in /root,
# including the toolchain configuration root uses from there; on a reused
# container, what an earlier sealed (which let the agent own /root) left
# there is moved into /home/agent at boot (privsep.ReclaimHome). Without a
# usable agent account sealed refuses to provision (privsep.Required).
RUN useradd --system --no-create-home --home-dir /home/agent --shell /usr/sbin/nologin agent

ENV HOME=/root

# Node from the official tarball (debian's node is too old for the SDK).
ARG NODE_VERSION=24.22.3
#
# --no-same-owner: the release tarball records its build user's uid/gid
# (1001), and GNU tar run as root restores it by default — onto
# /usr/local/bin and /usr/local/lib as well, since they are directory
# entries of the archive. sealed resolves every command it runs, as root
# (RootCommand) or as the agent (AgentCommand, Sweep), only in PATH
# directories owned by root and writable by nobody else (privsep.LookPath),
# so the toolchain must be root-owned (checked at the end of this file).
RUN curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
      -o /tmp/node.tar.xz \
 && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner \
 && rm /tmp/node.tar.xz \
 && node --version && npm --version

# The owner's agent's browser, off until the owner lists it in the agent's
# settings (others.mcpServers, see images/harness/browser/README.md): Debian's
# Chromium with Latin and CJK fonts, the Playwright MCP server at a pinned
# version (its playwright and playwright-core are pinned exactly by it; no
# browser download, it drives /usr/bin/chromium), TigerVNC's X server (the
# screen the owner's standby page streams, on loopback), and
# sealed-browser-mcp (images/harness/browser), which runs them behind
# sealed's credential proxy and hands human checks and logins to the owner.
# Root's, like the rest of /usr: the agent can run them, not change them.
ARG PLAYWRIGHT_MCP_VERSION=0.0.84
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-liberation fonts-noto-cjk tigervnc-standalone-server \
 && rm -rf /var/lib/apt/lists/* \
 && chromium --version \
 && test -x /usr/bin/Xtigervnc && command -v xkbcomp \
 && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install -g --no-fund --no-audit "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" \
 && test "$(node -p "require('/usr/local/lib/node_modules/@playwright/mcp/package.json').version")" = "${PLAYWRIGHT_MCP_VERSION}" \
 && command -v playwright-mcp
COPY images/harness/browser/src /usr/local/lib/sealed-browser-mcp/src
COPY images/harness/browser/ui /usr/local/lib/sealed-browser-mcp/ui
COPY images/harness/browser/vendor /usr/local/lib/sealed-browser-mcp/vendor
RUN chown -R root:root /usr/local/lib/sealed-browser-mcp \
 && chmod -R u=rwX,go=rX /usr/local/lib/sealed-browser-mcp \
 && chmod 0755 /usr/local/lib/sealed-browser-mcp/src/main.mjs \
 && ln -s /usr/local/lib/sealed-browser-mcp/src/main.mjs /usr/local/bin/sealed-browser-mcp

# Where sealed installs the harness packages it runs:
# /opt/0g-harness/<sha256 of the package>/, root's, directories 0755 and
# files 0644 (0755 when executable). The agent user can read and run them,
# not change them. Empty in the image.
RUN install -d -o root -g root -m 0755 /opt/0g-harness

COPY --from=storage-builder /out/0g-storage-client /usr/local/bin/0g-storage-client
COPY --from=bootstrap-builder /app/loader /loader

# sealed resolves every command it runs by name — as root (RootCommand) and
# as the agent (AgentCommand, Sweep) alike — only through PATH directories
# whose whole resolved path is owned by root and writable by nobody else,
# and the resolved binary must be root-owned too (privsep.LookPath; the boot
# log lists PATH entries it rejected). Fail the build, rather than the first
# boot, when that does not hold for a command sealed needs here.
RUN for c in npm node python3 pkill 0g-storage-client; do \
      w="$(command -v "$c")" || { echo "$c: not on PATH" >&2; exit 1; }; \
      for p in "$(readlink -f "$w")" "$(readlink -f "$(dirname "$w")")"; do \
        while :; do \
          o="$(stat -c '%u %a' "$p")"; \
          if [ "${o% *}" != 0 ] || [ $(( 0${o#* } & 022 )) -ne 0 ]; then \
            echo "$p (uid ${o% *}, mode ${o#* }) is not root-only: privsep.LookPath will not resolve $c" >&2; exit 1; \
          fi; \
          [ "$p" = / ] && break; p="$(dirname "$p")"; \
        done; \
      done; \
    done

# The loader runs as PID 1: it picks the sealed version the chain lists,
# downloads it, checks it against its hash right before it runs it as its
# child, forwards stop signals, reaps orphans, switches to the versions sealed
# stages for it, and restarts a sealed that exits (cmd/loader). sealed
# installs the harness package and spawns the harness once it has restored
# the agent's iData. ENTRYPOINT is REQUIRED on a standalone
# (non-0g-sandbox-base) image — without it the container boots a shell, never
# runs sealed, and fails as a provision timeout.
ENTRYPOINT ["/loader"]
EXPOSE 8080
