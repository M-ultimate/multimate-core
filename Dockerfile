# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
# multimate-proto is fetched from github.com/M-ultimate/multimate-contracts by cargo.
RUN cargo build --release -p multimate-server

FROM debian:bookworm-slim
RUN useradd --system --home /var/lib/multimate --create-home multimate \
 && apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/multimate-server /usr/local/bin/
USER multimate
VOLUME /var/lib/multimate
EXPOSE 8080 8444 8445
ENTRYPOINT ["multimate-server"]
CMD ["serve", "--rest-addr", "0.0.0.0:8080"]
