FROM --platform=linux/amd64 ubuntu:20.04

ARG APT_MIRROR=archive.ubuntu.com

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8 \
    TERM=xterm-256color

RUN sed -i "s|archive.ubuntu.com|${APT_MIRROR}|g; s|security.ubuntu.com|${APT_MIRROR}|g" /etc/apt/sources.list && \
    apt-get update && apt-get install -y --no-install-recommends -o Acquire::Retries=5 \
    gcc \
    gcc-multilib \
    libc6-i386 \
    libc6-dev-i386 \
    make \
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
    python3-setuptools \
    python3-wheel \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --upgrade "pip<24" && \
    pip3 install --no-cache-dir pwntools ROPgadget

WORKDIR /workspace
CMD ["/bin/bash"]
