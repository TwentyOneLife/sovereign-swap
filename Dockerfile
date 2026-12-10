# Development build and test image. Base pinned by digest: rust:1-slim-bookworm, rustc 1.99.1.
# clippy and rustfmt are fetched unpinned at image build; a release build vendors and pins its inputs.
FROM rust@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2
RUN rustup component add clippy rustfmt
# Fulcrum (the regtest Electrum server for the E1 ChainBackend test) links libbz2 at runtime; the
# slim base image does not ship it.
RUN apt-get update && apt-get install -y --no-install-recommends libbz2-1.0 \
    && rm -rf /var/lib/apt/lists/*
