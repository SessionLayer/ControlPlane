#!/usr/bin/env bash
# Builds the release jar inside the pinned build image.
#
#   scripts/release-build.sh <out-dir> [amd64|arm64]...
#
# Run from the repository root of the commit to build. Writes
# <out-dir>/controlplane.jar and <out-dir>/build-env.txt. Needs docker and git,
# and nothing else from the host. The jar is the same on every platform; the
# platform arguments are accepted (and checked) only so that every SessionLayer
# component's release build is called the same way.
#
# The release workflow runs this, and so does anyone who rebuilds a release:
# the image digest below and the files of the tagged commit are the whole build
# environment, and the release's provenance attests that commit. The jar is the
# release asset, and deploy/Dockerfile copies it into the container image as it
# is, so the image runs the bytes that were built here. The host contributes
# nothing that reaches them:
#
# - the image fixes the JDK: Corretto 25.0.4.8.1, the same build as the JVM the
#   container image runs;
# - Maven is the wrapper's distribution, which mvnw checks against the
#   distributionSha256Sum in .mvn/wrapper/maven-wrapper.properties. The image
#   has no unzip, without which mvnw would fetch the .tar.gz instead of the zip
#   that checksum is for; unzip comes from the image's own Amazon Linux release,
#   whose repositories are locked to that release;
# - the plugins and dependencies are the versions pom.xml pins, from Maven
#   Central;
# - the working tree, without target/ and .git/, is copied to /build, the same
#   path in every container, and project.build.outputTimestamp is the commit's
#   time, so no entry in the jar carries the time of the build.
#
# Each call is a fresh container with an empty local Maven repository, so
# calling this twice and comparing the digests is a real determinism check (CI
# and the release workflow do that).
#
# MAVEN_REPOSITORY, when set, names a host directory the container uses as its
# local Maven repository, read-write, instead of an empty one. CI points it at a
# cached ~/.m2/repository: a build from an empty repository fetches every plugin
# and dependency from Maven Central, twice per run, and Central answers bursts
# of requests with 429. The dependencies are the same files either way, so the
# jar does not change. The release workflow leaves it unset and resolves
# everything from Maven Central.
#
# MAVEN_WRAPPER_DISTS, when set, names a ~/.m2/wrapper/dists tree in which the
# wrapper has already installed this distribution, after checking it against
# distributionSha256Sum, to seed the container with. Maven Central sometimes
# refuses the distribution for minutes at a time, so CI and the release job
# fetch it on the runner, with retries, and pass it in.
#
# MAVEN_SETTINGS, when set, names a host Maven settings file the container's
# Maven reads (-s), mounted read-only. CI points it at
# .github/ci-maven-settings.xml, which resolves through Google's mirror of Maven
# Central: Central answers runners with 429 for minutes at a time, and a cold
# MAVEN_REPOSITORY fetches everything. The mirror serves the same files, so the
# jar does not change. The release workflow leaves it unset and resolves
# everything from Maven Central.
set -euo pipefail

BUILD_IMAGE=amazoncorretto:25@sha256:10a3c794ac57ecfc386938283fba9da351c5f0bda3a155482a1193b9806f1854
JDK=Corretto-25.0.4.8.1

OUT=${1:?usage: scripts/release-build.sh <out-dir> [amd64|arm64]...}
shift
for arch in "$@"; do
	case "$arch" in
		amd64 | arm64) ;;
		*) echo "unsupported architecture: $arch (expected amd64 or arm64)" >&2; exit 2 ;;
	esac
done
[ -f pom.xml ] && [ -x mvnw ] || { echo "run from the repository root" >&2; exit 2; }
grep -q '^distributionSha256Sum=' .mvn/wrapper/maven-wrapper.properties ||
	{ echo ".mvn/wrapper/maven-wrapper.properties pins no distributionSha256Sum" >&2; exit 1; }

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
OUTPUT_TIMESTAMP=$(git log -1 --format=%cI)

seed=()
if [ -n "${MAVEN_WRAPPER_DISTS:-}" ]; then
	[ -d "$MAVEN_WRAPPER_DISTS" ] || { echo "MAVEN_WRAPPER_DISTS is not a directory: $MAVEN_WRAPPER_DISTS" >&2; exit 2; }
	seed=(-v "$(cd "$MAVEN_WRAPPER_DISTS" && pwd):/seed/wrapper-dists:ro")
fi
if [ -n "${MAVEN_REPOSITORY:-}" ]; then
	mkdir -p "$MAVEN_REPOSITORY"
	seed+=(-v "$(cd "$MAVEN_REPOSITORY" && pwd):/root/.m2/repository" -e MAVEN_REPOSITORY_MOUNTED=1)
fi
if [ -n "${MAVEN_SETTINGS:-}" ]; then
	[ -f "$MAVEN_SETTINGS" ] || { echo "MAVEN_SETTINGS is not a file: $MAVEN_SETTINGS" >&2; exit 2; }
	seed+=(-v "$(cd "$(dirname "$MAVEN_SETTINGS")" && pwd)/$(basename "$MAVEN_SETTINGS"):/seed/settings.xml:ro")
fi

docker run --rm --platform linux/amd64 \
	-v "$PWD:/src:ro" -v "$OUT:/out" "${seed[@]}" \
	-e OUTPUT_TIMESTAMP="$OUTPUT_TIMESTAMP" -e BUILD_IMAGE="$BUILD_IMAGE" -e JDK="$JDK" \
	-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
	"$BUILD_IMAGE" bash -euo pipefail -c '
		java -version 2>&1 | grep -q "Runtime Environment $JDK " ||
			{ echo "the image has $(java -version 2>&1 | sed -n 2p), not $JDK" >&2; exit 1; }
		dnf install -y -q --setopt=install_weak_deps=False unzip >/dev/null

		mkdir /build
		cp -a /src/. /build/
		rm -rf /build/target /build/.git
		cd /build

		# mvnw makes one download attempt for the Maven distribution, so a single
		# failed fetch from Maven Central would fail the build: seed it, or install
		# it first, with retries. A seeded distribution makes the loop a no-op.
		if [ -d /seed/wrapper-dists ]; then
			mkdir -p /root/.m2/wrapper/dists
			cp -R /seed/wrapper-dists/. /root/.m2/wrapper/dists/
		fi
		for attempt in 1 2 3 4 5; do
			./mvnw -B -ntp --version >/dev/null && break
			[ "$attempt" -lt 5 ] || { echo "the Maven distribution could not be fetched after $attempt attempts" >&2; exit 1; }
			echo "fetching the Maven distribution failed (attempt $attempt of 5); retrying" >&2
			sleep $((attempt * 15))
		done
		# .mvn/maven.config, copied with the tree, sets the resolver to retry 429
		# and 503 from Maven Central eight times, ten seconds apart.
		settings=()
		if [ -f /seed/settings.xml ]; then
			settings=(-s /seed/settings.xml)
		fi
		./mvnw -B -ntp -q "${settings[@]}" -DskipTests -Dproject.build.outputTimestamp="$OUTPUT_TIMESTAMP" package

		jars=()
		for jar in target/controlplane-*.jar; do
			case "$jar" in *-sources.jar | *-javadoc.jar | *.original) ;; *) jars+=("$jar") ;; esac
		done
		[ "${#jars[@]}" = 1 ] || { echo "expected one jar in target/, found: ${jars[*]}" >&2; exit 1; }
		cp "${jars[0]}" /out/controlplane.jar

		{
			echo "image: $BUILD_IMAGE"
			echo "project.build.outputTimestamp: $OUTPUT_TIMESTAMP"
			echo "java: $(java -version 2>&1 | sed -n 2p)"
			echo "maven: $(./mvnw -B -ntp --version | head -1)"
			echo "unzip: $(rpm -q unzip)"
			echo "built: ${jars[0]#target/}"
			echo "sha256: $(sha256sum /out/controlplane.jar | cut -d" " -f1)"
		} >/out/build-env.txt
		chown "$HOST_UID:$HOST_GID" /out/controlplane.jar /out/build-env.txt
		if [ -n "${MAVEN_REPOSITORY_MOUNTED:-}" ]; then
			chown -R "$HOST_UID:$HOST_GID" /root/.m2/repository
		fi
	'
cat "$OUT/build-env.txt"
