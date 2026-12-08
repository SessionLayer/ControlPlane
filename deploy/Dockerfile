# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# SessionLayer Control Plane - production image.
#
# Nothing is compiled here. scripts/release-build.sh builds the jar inside its
# digest-pinned build image, and this file copies it in as it is, so the image
# runs exactly the bytes that were built and checked there: a release's image
# carries the release asset itself, and the release workflow checks the jar in
# both platforms' images against the digest it built. Build it first, from the
# repository root:
#
#   scripts/release-build.sh dist
#   docker build -f deploy/Dockerfile -t sessionlayer/controlplane:dev .
#
# The jar is architecture-neutral, and the runtime is copied per target platform
# out of the Corretto image, so nothing executes for a foreign architecture and
# the build needs no emulation. The final image is distroless - no shell, no
# package manager, no compiler, and no JDK tooling.
#
# Bases are pinned by digest; the tag alongside is for readability, the same
# convention this project uses for GitHub Actions.
#
# The image does not itself drop privileges or apply seccomp/Landlock, unlike
# the Gateway: the JVM has no equivalent in-process hardening layer, so the
# container boundary that deploy/kubernetes/control-plane.yaml and
# deploy/systemd/ establish is the whole defence here, not a second layer on
# top of one.

# The jar at the path the image runs it from, readable by the runtime user
# whatever mode it had in the build context. It is copied into an /app that
# already exists: a COPY --chmod that has to create the directory gives the
# directory the file's mode, which uid 65532 cannot enter.
FROM scratch AS app
WORKDIR /app
COPY --chmod=0644 dist/controlplane.jar /app/controlplane.jar

# ---- image ----
# The runtime is Corretto's own, copied onto a distroless base. It is deliberately
# not a jlink-derived set: `COPY --from` resolves per target platform and executes
# nothing, whereas jlink would have to RUN on the target platform and so would drag
# QEMU into every build. It is also the general-purpose module set rather than one
# derived from static analysis of this application's bytecode, because Spring
# resolves modules reflectively and a jdeps-derived set can omit one an uncommon
# runtime path needs.
#
# Same vendor and same build as the JDK scripts/release-build.sh compiles the jar
# with (Corretto 25.0.4.8.1) - a JVM in production that nothing was tested on is
# exactly the drift the release's pinned build JDK exists to prevent.
#
# `bin/` is not copied wholesale: only the launcher, so the "no JDK tooling"
# property above holds literally rather than approximately.
FROM gcr.io/distroless/java-base-debian12:nonroot@sha256:a9930cad62d02853d7f3dede7281c4b916cbf74493c2d8d38564121aad92bf6c

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="SessionLayer Control Plane" \
      org.opencontainers.image.description="API-first control and management plane for SessionLayer." \
      org.opencontainers.image.source="https://github.com/SessionLayer/ControlPlane" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"

COPY --from=amazoncorretto:25-headless@sha256:770e291fe5d1bc20254c49489a6762095fa93937c11fa5e7408c3a3e4e04931e /usr/lib/jvm/java-25-amazon-corretto/lib      /opt/java/lib
COPY --from=amazoncorretto:25-headless@sha256:770e291fe5d1bc20254c49489a6762095fa93937c11fa5e7408c3a3e4e04931e /usr/lib/jvm/java-25-amazon-corretto/conf     /opt/java/conf
COPY --from=amazoncorretto:25-headless@sha256:770e291fe5d1bc20254c49489a6762095fa93937c11fa5e7408c3a3e4e04931e /usr/lib/jvm/java-25-amazon-corretto/release  /opt/java/release
COPY --from=amazoncorretto:25-headless@sha256:770e291fe5d1bc20254c49489a6762095fa93937c11fa5e7408c3a3e4e04931e /usr/lib/jvm/java-25-amazon-corretto/legal    /opt/java/legal
COPY --from=amazoncorretto:25-headless@sha256:770e291fe5d1bc20254c49489a6762095fa93937c11fa5e7408c3a3e4e04931e /usr/lib/jvm/java-25-amazon-corretto/bin/java  /opt/java/bin/java
COPY --from=app /app/ /app/

# The JVM needs a writable java.io.tmpdir whatever the root filesystem is
# (HotSpot's hsperfdata mappings, Netty unpacking its epoll .so) - mount a tmpfs
# here. Nothing else is written locally: CA keys and all other state live in
# Postgres, KEK-wrapped, and logging is stdout only.
VOLUME ["/tmp"]

EXPOSE 8080 9443

# Numeric, so Kubernetes runAsNonRoot can enforce it without an /etc/passwd
# lookup. 65532 is what the distroless base declares and what the Gateway and
# Agent images already run as; a second convention for one component is one more
# number to keep in step across an image, a manifest and a chart. It owns
# nothing in the image, which is fine because every writable path is mounted in.
USER 65532:65532

ENTRYPOINT ["/opt/java/bin/java", "-jar", "/app/controlplane.jar"]
