# Slim image: python:3.12-slim (multi-arch index, pinned by digest; amd64 and arm64) plus only what the
# action needs to scan npm, pip and Maven projects: Node/npm and Maven with a headless JRE.
# No Gradle, .NET, Mono, Scancode, SCANOSS or ts-deepscan (v1 had them; stay on @v1 if you need them).
# ts-scan 2.0.0 is a major upgrade that is deliberately not on Docker Hub "latest" / PyPI yet, so v1
# pipelines keep working. It is installed from the exact commit of its 2.0.0 source, WITHOUT the optional
# extra [analyse] (that extra is what pulls in Scancode, SCANOSS and ts-deepscan).
# Replace the commit pin by the release once ts-scan 2.0.0 is released. See README, "Updating the pins".
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG TS_SCAN_VERSION=2.0.0
ARG TS_SCAN_REF=e62f1de630a090ca40915b7a5320959cc1c3855d

# Scan tooling: Node/npm, Maven + headless JRE (no GUI/audio libraries).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates nodejs npm maven default-jre-headless \
    && rm -rf /var/lib/apt/lists/*

# ts-scan from the pinned commit, base install only (no [analyse]).
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && pip install --no-cache-dir "ts-scan @ git+https://github.com/TrustSource/ts-scan.git@${TS_SCAN_REF}" \
    && apt-get purge -y git && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && test "$(ts-scan --version | awk '{print $NF}')" = "${TS_SCAN_VERSION}"

COPY VERSION /VERSION
COPY entrypoint.sh /entrypoint.sh
COPY tsverify /opt/ts-scan-action/tsverify
RUN chmod +x /entrypoint.sh

WORKDIR /
ENTRYPOINT ["/entrypoint.sh"]
