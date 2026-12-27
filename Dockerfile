# syntax=docker/dockerfile:1

# Two runtime targets share one fully static binary:
#   docker build --target busybox -t springbok:busybox .
#   docker build --target alpine  -t springbok:alpine  .

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev gcc make cmake
ARG TARGETARCH
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# Locked and per architecture: concurrent builds corrupt a shared cargo cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=springbok-cargo-$TARGETARCH,sharing=locked \
    --mount=type=cache,target=/src/target,id=springbok-target-$TARGETARCH,sharing=locked \
    cargo build --release --locked && cp target/release/springbok /springbok
# Owned by the unprivileged runtime user, so certificates can be stored.
RUN mkdir -m 700 /data && mkdir /www

FROM alpine:3 AS alpine
COPY --from=build /springbok /usr/local/bin/springbok
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build /www /www
USER 65532:65532
VOLUME /data
EXPOSE 80 443
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s CMD ["/usr/local/bin/springbok", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/springbok"]

FROM busybox:musl AS busybox
COPY --from=build /springbok /usr/local/bin/springbok
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build /www /www
USER 65532:65532
VOLUME /data
EXPOSE 80 443
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s CMD ["/usr/local/bin/springbok", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/springbok"]
