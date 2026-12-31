# ZAP from its release tarball, with only the add-ons a scan uses. The upstream
# image isn't used: its tag is rebuilt with newer add-ons at any time, and it
# carries browsers, Python and the marketplace.
#
# The tarball's checksum pins ZAP and every add-on in it; the list below names
# each add-on with its version, so a new release can't add or swap one unseen.
FROM eclipse-temurin:21-jre-alpine-3.23@sha256:ede6cb5d82663c549e1656c160d25c63c3607085ea5a78005af81a72e6f62d0e AS unpack
ARG ZAP_VERSION=2.17.1
ARG ZAP_SHA256=422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58
ADD --checksum=sha256:${ZAP_SHA256} https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz /zap.tar.gz
# Three are only there because ZAP needs them. It doesn't start without callhome
# (-silent and -notel keep that quiet, and there is nothing to call from the
# scan's network). spider and ascanrules don't load without database and oast;
# no rule that uses oast is on.
RUN set -eu; \
    mkdir -p /opt/zap/plugin; \
    tar -xzf /zap.tar.gz -C /tmp; \
    src="/tmp/ZAP_${ZAP_VERSION}"; \
    for a in \
      ascanrules-release-84 \
      automation-beta-0.62.0 \
      callhome-release-0.23.0 \
      commonlib-release-1.44.0 \
      database-alpha-0.9.0 \
      graphql-alpha-0.35.0 \
      network-beta-0.33.0 \
      oast-beta-0.26.0 \
      openapi-beta-58 \
      pscan-alpha-0.6.0 \
      pscanrules-release-79 \
      reports-release-0.46.0 \
      retire-release-0.69.0 \
      spider-release-0.20.0 \
    ; do cp "$src/plugin/$a.zap" /opt/zap/plugin/; done; \
    cp -R "$src/zap-${ZAP_VERSION}.jar" "$src/lib" "$src/db" "$src/lang" "$src/xml" "$src/license" /opt/zap/; \
    mv "/opt/zap/zap-${ZAP_VERSION}.jar" /opt/zap/zap.jar; \
    chmod -R a+rX,go-w /opt/zap

FROM eclipse-temurin:21-jre-alpine-3.23@sha256:ede6cb5d82663c549e1656c160d25c63c3607085ea5a78005af81a72e6f62d0e
COPY --from=unpack /opt/zap /opt/zap
# ZAP's traditional-json-plus report (Apache-2.0) without the request and
# response bodies: a scan of a large site wouldn't fit in ZAP's memory, and
# bodies have no business outside the sandbox.
COPY --chmod=a+rX,go-w scanners/zap/report-templates /opt/zap/reports
USER 65532:65532
WORKDIR /tmp
ENV HOME=/tmp
ENTRYPOINT []
