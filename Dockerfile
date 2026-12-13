# ts-scan 2.0.0 is not published on PyPI or Docker Hub yet (latest there: 1.10.0, which scans its own
# environment instead of the workspace). It is installed from the exact commit of the 2.0.0 source.
# To update the pin: set TS_SCAN_VERSION to the new release and TS_SCAN_REF to its tag or commit SHA,
# or, once published, replace the git install by `pip install ts-scan==${TS_SCAN_VERSION}`.
FROM python:3.12-slim

# npm and maven: needed by the Node and Maven scanners. Gradle, .NET and Mono of the former
# trustsource/ts-scan base image are not included (see README, limits).
ARG TS_SCAN_VERSION=2.0.0
ARG TS_SCAN_REF=e62f1de630a090ca40915b7a5320959cc1c3855d

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates npm maven \
    && pip install --no-cache-dir packaging "ts-scan @ git+https://github.com/TrustSource/ts-scan.git@${TS_SCAN_REF}" \
    && apt-get purge -y git && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && test "$(ts-scan --version | awk '{print $NF}')" = "${TS_SCAN_VERSION}"

COPY VERSION /VERSION
COPY entrypoint.sh /entrypoint.sh
COPY tsverify /tsverify
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
