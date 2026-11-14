FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    g++ \
    binutils \
    openjdk-21-jdk-headless \
    python3 \
    git \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY . /workspace

# Build C++ test corpus binaries (both with symbols and stripped)
RUN mkdir -p test_corpus/build && cd test_corpus/build \
    && cmake .. \
    && make -j$(nproc)

CMD ["bash"]
