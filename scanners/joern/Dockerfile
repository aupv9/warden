# The flow analysis: Warden's engine (src/) on Joern's libraries. Build from the repository's root:
#   docker build -f scanners/joern/Dockerfile .
# Joern itself is never downloaded as a program: jars.lock names the libraries it is made of, each with its SHA-256.
# With `--build-context jars=<dir>` a jar that is in <dir> is taken from there (and checked all the same).

FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b AS java

FROM scratch AS jars

FROM --platform=$BUILDPLATFORM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b AS build
COPY scanners/joern/jars.lock /build/jars.lock
RUN --mount=type=bind,from=jars,target=/jars set -eu; \
    mkdir -p /build/only /opt/warden/lib; \
    while read -r sum path use; do \
      case "$sum" in ''|'#'*) continue;; esac; \
      jar="${path##*/}"; to=/opt/warden/lib/$jar; [ "$use" != build ] || to=/build/only/$jar; \
      if [ -f "/jars/$jar" ]; then cp "/jars/$jar" "$to"; else \
        curl -fsSL --proto '=https' --retry 8 --retry-delay 20 --max-time 600 -o "$to" "https://repo1.maven.org/maven2/$path"; fi; \
      echo "$sum  $to" | sha256sum -c --quiet -; \
      [ "$use" = build ] || printf ':%s' "$to" >> /build/classpath; \
    done < /build/jars.lock
COPY scanners/joern/src /build/src
COPY scanners/joern/flow.args /build/flow.args
COPY scanners/joern/resources /opt/warden/classes
RUN set -eu; cp="/opt/warden/classes$(cat /build/classpath)"; \
    java -Xmx2g -cp "$cp:/build/only/*" dotty.tools.dotc.Main -color:never -classpath "$cp" -d /opt/warden/classes /build/src/*.scala; \
    { cat /build/flow.args; echo "-cp $cp"; echo warden.flow.Main; } > /opt/warden/flow.args; \
    chmod -R a=rX /opt/warden
COPY rules/flow/*.json /opt/warden/rules/
COPY LICENSE scanners/joern/LICENSE.joern /opt/warden/

# glibc and nothing else: no shell, no package manager.
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
COPY --from=java /opt/java/openjdk /opt/java/openjdk
# File names are bytes: without a UTF-8 locale Java can't open those that aren't ASCII, and the base has none.
COPY --from=java /usr/lib/locale/C.utf8 /usr/lib/locale/C.utf8
COPY --from=build /opt/warden /opt/warden
ENV PATH=/opt/java/openjdk/bin LC_ALL=C.UTF-8 HOME=/tmp
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT []
CMD ["java", "@/opt/warden/flow.args"]
