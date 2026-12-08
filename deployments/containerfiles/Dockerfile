# Builds the three Quartz programs: pd (node), pcli (wallet) and
# cometbft-quartz (consensus engine).
#
#   docker build -f deployments/containerfiles/Dockerfile -t quartz .

FROM docker.io/rust:1.95-slim-bookworm AS rust-build
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential clang libclang-dev pkg-config libssl-dev git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p pd -p pcli

FROM docker.io/golang:1.27-bookworm AS go-build
WORKDIR /src
COPY consensus consensus
RUN sh consensus/build.sh /out/cometbft-quartz

FROM docker.io/debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 quartz
COPY --from=rust-build /src/target/release/pd /src/target/release/pcli /usr/local/bin/
COPY --from=go-build /out/cometbft-quartz /usr/local/bin/
USER quartz
WORKDIR /home/quartz
# gRPC for wallets, consensus p2p, consensus RPC
EXPOSE 8080 26656 26657
CMD ["pd", "start"]
