FROM --platform=linux/amd64 ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8 \
    TERM=xterm-256color

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc-multilib \
    g++-multilib \
    libc6-i386 \
    libc6-dev-i386 \
    gdb \
    binutils \
    file \
    strace \
    patchelf \
    nasm \
    socat \
    procps \
    python3 \
    python3-pip \
    python3-dev \
    libffi-dev \
    libssl-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --upgrade "pip<24" && \
    pip3 install --no-cache-dir pwntools ROPgadget

WORKDIR /workspace
CMD ["/bin/bash"]
