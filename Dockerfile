# Slim image: python:3.12-slim (multi-arch index, pinned by digest; amd64 and arm64) plus only what the
# action needs to scan npm, pip and Maven projects: Node/npm, Maven with a headless JRE, and Syft.
# No Gradle, .NET, Mono, Scancode, SCANOSS or ts-deepscan (v1 had them; stay on @v1 if you need them).
# ts-scan 2.0.0 is a major upgrade that is deliberately not on Docker Hub "latest" / PyPI yet, so v1
# pipelines keep working. It is installed from the exact commit of its 2.0.0 source, WITHOUT the optional
# extra [analyse] (that extra is what pulls in Scancode, SCANOSS and ts-deepscan).
# Replace the commit pin by the release once ts-scan 2.0.0 is released. See README, "Updating the pins".
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG TS_SCAN_VERSION=2.0.0
ARG TS_SCAN_REF=e62f1de630a090ca40915b7a5320959cc1c3855d
ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
ARG TARGETARCH

# Scan tooling: Node/npm, Maven + headless JRE (no GUI/audio libraries).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl nodejs npm maven default-jre-headless \
    && rm -rf /var/lib/apt/lists/*

# Syft, pinned by version and verified against a checksum pinned here.
RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
        amd64) sha="${SYFT_SHA256_AMD64}" ;; \
        arm64) sha="${SYFT_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && curl -sSfL -o /tmp/syft.tgz "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${arch}.tar.gz" \
    && echo "${sha}  /tmp/syft.tgz" | sha256sum -c - \
    && tar -xzf /tmp/syft.tgz -C /usr/local/bin syft \
    && rm /tmp/syft.tgz \
    && syft --version \
    && apt-get purge -y curl && apt-get autoremove -y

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
