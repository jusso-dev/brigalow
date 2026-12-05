FROM golang:1.27-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS cosign
RUN go install -tags=pkcs11key github.com/sigstore/cosign/v2/cmd/cosign@v2.6.0

FROM rust:1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS tools-base
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 openssl opensc softhsm2 osslsigncode libengine-pkcs11-openssl \
    gnupg gnupg-pkcs11-scd default-jre-headless gcc-mingw-w64-x86-64 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=cosign /go/bin/cosign /usr/local/bin/cosign
RUN curl --fail --silent --show-error --location https://github.com/ebourg/jsign/releases/download/7.6/jsign-7.6.jar -o /usr/local/lib/jsign.jar \
    && echo '6cf58aa080e7ff82656f320cff8d4a3bff30408df8766806dcba3740dd839fa5  /usr/local/lib/jsign.jar' | sha256sum --check

FROM tools-base AS tools-build
WORKDIR /work
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY deploy/dev ./deploy/dev
COPY examples ./examples
RUN cargo build --locked -p brig -p brigalow-pkcs11 -p brigalow-server --bin brigalow-ca --bin brigalow-audit --bin brig --lib \
    && cargo test --locked -p brigalow-server --test identity --features tool-tests --no-run --message-format=json-render-diagnostics > /tmp/identity.json \
    && python3 deploy/dev/copy_test_binary.py identity /tool-tests < /tmp/identity.json
FROM tools-base
WORKDIR /work
RUN mkdir -p /work/crates/brigalow-server
COPY --from=tools-build /tool-tests /tool-tests
COPY --from=tools-build /work/target/debug/libbrigalow_pkcs11.so /work/target/debug/libbrigalow_pkcs11.so
COPY --from=tools-build /work/target/debug/brig /work/target/debug/brig
COPY --from=tools-build /work/target/debug/brigalow-ca /work/target/debug/brigalow-ca
COPY --from=tools-build /work/target/debug/brigalow-audit /work/target/debug/brigalow-audit
COPY deploy/dev ./deploy/dev
COPY actions ./actions
COPY scripts/verify_release.py scripts/package_release.py scripts/operator_release.py ./scripts/
ENTRYPOINT ["/tool-tests", "tool", "--nocapture", "--test-threads=1"]
