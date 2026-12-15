# syntax=docker/dockerfile:1
#
# The reverse proxy: Caddy 2.11.7 rebuilt from source with golang.org/x/net v0.60.0, until a Caddy
# release carries the fix (TDD-identity-kernel-005 §Images the Stack Runs, STD-GLB-009 1.8.0
# §Container Images rules 9 and 10). The official caddy:2.11.7-alpine binary is built with go1.26.8 and
# x/net v0.59.0, and is reachable from the public network on 80 and 443: GO-2026-6612 (automatable,
# total technical impact) is to be fixed within 3 days of 2026-10-10. GO-2026-6608 and GO-2026-6613 are
# in the HTTP/1 path, so turning HTTP/2 off would not close them.
#
# The build is the one Caddy documents: the :builder image runs xcaddy, and the second FROM overlays the
# new binary on the regular caddy image. `--replace` writes only a replace directive to go.mod, so the
# module graph is Caddy's own with x/net moved. The builder's Go (1.27.5) carries the standard library
# fixes. When a Caddy release ships x/net >= v0.60.0 and Go >= 1.26.9, this file goes and compose pulls
# that release by digest again.
#
# Bases pinned by digest, with the tag each was resolved from beside it.

# caddy:2.11.9-builder-alpine, rebuilt upstream 2026-12-13, resolved 2026-12-15 (go1.27.5, xcaddy v0.4.7).
# The builder runs xcaddy for whichever Caddy version the build names; its tag only names its own default.
FROM caddy@sha256:9b3b78b3c3217d80a9c3b1ed0bef225f88a08b13b6ab49d2acb9c25236ce2d8b AS build
# Modules come through GOPROXY, set in .env (STD-GLB-009 §Development Server Deployment, rule 7). go.sum
# and the checksum database verify each one whichever way it arrives.
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
# go-jose v4.1.5, which Caddy 2.11.7 resolves, is GHSA-mgcc-cww5-fp2q (CVE-2026-116587, found
# 2026-10-28): a crafted RSA key in a JWK makes parsing use excess CPU. v4.1.6 fixes it, and no Caddy
# release carries it yet, so the build replaces it the same way.
# 2026-11-10: golang.org/x/net v0.60.0 is GO-2026-6860 (High) and klauspost/compress v1.20.1 is
# GO-2026-6865 (High); v0.62.0 and v1.20.2 fix them, so both are replaced too.
# 2026-12-15: x/net v0.62.0 and the standard library before go1.27.5 are GO-2026-7052 (CVE-2026-97047,
# published 2026-12-08), unbounded CPU when a reverse proxy forwards many trailers; x/net v0.64.0 and the
# builder's go1.27.5 fix it.
RUN xcaddy build v2.11.7 --replace golang.org/x/net=golang.org/x/net@v0.64.0 \
      --replace github.com/go-jose/go-jose/v4=github.com/go-jose/go-jose/v4@v4.1.6 \
      --replace github.com/klauspost/compress=github.com/klauspost/compress@v1.20.2 --output /usr/bin/caddy
# The build fails unless the binary carries what it is built for: x/net v0.64.0, go-jose v4.1.6 and compress v1.20.2 as
# the modules compiled in (the replace line, `=>`, when there is one), and a standard library no older
# than go1.27.5.
RUN go version -m /usr/bin/caddy | awk ' \
      NR == 1 { go = $2 } \
      $1 == "dep" { m = $2; if (m == "golang.org/x/net" || m == "github.com/go-jose/go-jose/v4" || m == "github.com/klauspost/compress") v[m] = $3; else m = "" } \
      $1 == "=>" && m != "" { v[m] = $3 } \
      END { print go, "golang.org/x/net", v["golang.org/x/net"], "go-jose/v4", v["github.com/go-jose/go-jose/v4"], "compress", v["github.com/klauspost/compress"]; \
            exit (v["golang.org/x/net"] != "v0.64.0" || v["github.com/go-jose/go-jose/v4"] != "v4.1.6" || v["github.com/klauspost/compress"] != "v1.20.2") }' && \
    [ "$(printf 'go1.27.5\n%s\n' "$(go version -m /usr/bin/caddy | head -n 1 | awk '{print $2}')" | sort -V | head -n 1)" = go1.27.5 ]

# caddy:2.11.7-alpine, resolved 2026-10-07
FROM caddy@sha256:d8542f48d34a9cf4e4c11a478865229840e87e4c96ea3f439101f31a5d35f75f
# CVE-2026-85091: the pinned image carries zlib 1.3.2-r0, and Alpine ships the fix as 1.3.2-r1.
# CVE-2026-111497 (Critical, found 2026-10-24): it carries brotli-libs 1.2.0-r0, and Alpine 3.23 ships
# the fix as 1.2.1-r0. curl and libcurl 8.22.0-r0 (found 2026-10-26; seven Critical and 17 High, among
# them CVE-2026-87866 and CVE-2026-94265, Automatable yes): Alpine ships the fixes as 8.23.0-r0. A
# constraint fails the build when no repository has it. Each goes when the pin moves to an image that
# carries its fix.
# CVE-2026-107891 (High, found 2026-11-05): musl 1.2.5-r23; Alpine ships the fix as 1.2.5-r24.
# CVE-2026-88823, CVE-2026-95691, CVE-2026-95692 and CVE-2026-107496 (High, found 2026-11-24):
# libcrypto3 and libssl3 3.5.8-r0; Alpine ships the fixes as 3.5.9-r1.
# CVE-2026-140044 (High, found 2026-12-11): busybox, busybox-binsh and ssl_client 1.37.0-r30; Alpine 3.23
# ships the fix as 1.37.0-r31.
RUN apk add --no-cache 'zlib>=1.3.2-r1' 'brotli-libs>=1.2.1-r0' 'curl>=8.23.0-r0' 'libcurl>=8.23.0-r0' \
      'musl>=1.2.5-r24' 'musl-utils>=1.2.5-r24' 'libcrypto3>=3.5.9-r1' 'libssl3>=3.5.9-r1' \
      'busybox>=1.37.0-r31' 'busybox-binsh>=1.37.0-r31' 'ssl_client>=1.37.0-r31'
COPY --from=build /usr/bin/caddy /usr/bin/caddy
