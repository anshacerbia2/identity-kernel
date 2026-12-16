# syntax=docker/dockerfile:1
#
# realm-apply as a one-shot container, so `docker compose up` brings the realm to the definition
# instead of leaving that to a remembered command. It needs git at run time: it reads the definition
# at the revision it last applied with `git show`, which is how it tells console drift from a
# changed definition. So the runtime image is Alpine with git, and the repository is mounted read-only.
#
# Bases pinned by digest, with the tag each was resolved from beside it.

# golang:1.26.12-alpine, resolved from Docker Hub on 2026-12-16
FROM golang@sha256:426fae1bef2c468880e78a07e6d4ebf66488d516850a135b8fa2e8abdf45f3dd AS build
WORKDIR /src
# The module has no dependencies, so there is nothing to download: no proxy is involved, and a
# network that intercepts one does not break this build.
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/realm-apply ./cmd/realm-apply && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/client-key ./cmd/client-key && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/signing-key ./cmd/signing-key

# alpine:3.24, resolved 2026-10-10
FROM alpine@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
# git and nothing else (STD-GLB-009 1.8.0 §Container Images rule 10, TDD-identity-kernel-005 §Images
# the Stack Runs). The image used to be alpine/git, which also brings git-lfs, a Go binary realm-apply
# never runs, and perl. apk resolves git at build time from Alpine's index, so the package versions
# float within the pinned release while the base stays named by digest; the constraint below is the
# floor. CVE-2026-85091: alpine:3.24 carries zlib 1.3.2-r0, and Alpine ships the fix as 1.3.2-r1. The
# build fails when no repository has it, and the constraint goes when the pin moves to an image that
# carries the fix.
# CVE-2026-107891 (High, found 2026-11-05): alpine:3.24 carries musl 1.2.6-r2, and Alpine ships the fix
# as 1.2.6-r3; the constraint goes when the pin moves to an image that carries it.
# CVE-2026-88823, CVE-2026-95691, CVE-2026-95692 and CVE-2026-107496 (High, found 2026-11-19):
# libcrypto3 and libssl3 3.5.8-r0; Alpine ships the fixes as 3.5.9-r1.
# CVE-2026-140044 (High, found 2026-12-11): busybox, busybox-binsh and ssl_client 1.37.0-r31; Alpine 3.24
# ships the fix as 1.37.0-r32.
RUN apk add --no-cache git 'zlib>=1.3.2-r1' 'musl>=1.2.6-r3' 'musl-utils>=1.2.6-r3' \
      'libcrypto3>=3.5.9-r1' 'libssl3>=3.5.9-r1' \
      'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32'
COPY --from=build /out/realm-apply /usr/local/bin/realm-apply
# client-key rides in the same image, so a server makes and installs client keys with the Docker
# it already has: no Go and no openssl on the host (new-client-key.sh, set-client-key.sh).
COPY --from=build /out/client-key /usr/local/bin/client-key
COPY --from=build /out/signing-key /usr/local/bin/signing-key
# The mounted checkout belongs to the host's user, and git refuses a repository owned by someone
# else. Trusting exactly that path, through the environment, writes no config file.
ENV GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/repo
USER 65534:65534
ENTRYPOINT ["realm-apply"]
