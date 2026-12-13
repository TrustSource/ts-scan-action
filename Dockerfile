# Base: the former image trustsource/ts-scan:latest (ts-scan 1.10.0 plus Maven, npm, Gradle, .NET, Mono,
# Syft), pinned by digest so every package manager supported before stays available. It is amd64 only.
# ts-scan 2.0.0 is not published on PyPI or Docker Hub yet, so it is installed on top from the exact
# commit of its 2.0.0 source (the base ships 1.10.0, which scans its own environment, not the workspace).
# To update the pins see README, section "Updating the pins".
FROM trustsource/ts-scan@sha256:7baee04d1b98b3cac09646fa2b05d73b7acc0afd97739f1d700b5f5c3d79e10d

ARG TS_SCAN_VERSION=2.0.0
ARG TS_SCAN_REF=e62f1de630a090ca40915b7a5320959cc1c3855d

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && pip install --no-cache-dir "ts-scan[analyse] @ git+https://github.com/TrustSource/ts-scan.git@${TS_SCAN_REF}" \
    && apt-get purge -y git && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && test "$(ts-scan --version | awk '{print $NF}')" = "${TS_SCAN_VERSION}"

COPY VERSION /VERSION
COPY entrypoint.sh /entrypoint.sh
COPY tsverify /opt/ts-scan-action/tsverify
RUN chmod +x /entrypoint.sh

# The base image sets ENTRYPOINT ["ts-scan"] and WORKDIR /tmp/ts-scan; both are replaced here.
WORKDIR /
ENTRYPOINT ["/entrypoint.sh"]
