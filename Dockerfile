# Vendor HSM provider/configuration must be added by the operator; no software fallback.
FROM rust:1-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p brigalow-server -p brig

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/brigalow-server /src/target/release/brigalow-admin /src/target/release/brigalow-audit /src/target/release/brigalow-ca /src/target/release/brig /usr/local/bin/
COPY LICENSE /usr/share/doc/brigalow/LICENSE
USER 10001:10001
ENV BRIGALOW_MODE=production BRIGALOW_BIND=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=8s --start-period=10s --retries=3 CMD ["/usr/local/bin/brigalow-server", "--healthcheck"]
CMD ["/usr/local/bin/brigalow-server"]

# Disposable CI/local qualification only. Never publish this target as production.
FROM runtime AS test-runtime
USER 0
RUN apt-get update && apt-get install -y --no-install-recommends softhsm2 && rm -rf /var/lib/apt/lists/*
USER 10001:10001

# Default build excludes the software HSM test dependency.
FROM runtime AS production
