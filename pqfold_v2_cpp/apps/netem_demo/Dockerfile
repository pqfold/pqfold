# SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
# SPDX-License-Identifier: AGPL-3.0-or-later

FROM ubuntu:24.04 AS build

ARG DEBIAN_FRONTEND=noninteractive
ARG LIBOQS_REF=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83
ARG LIBOQS_SHA256=9efcddba2df9a0e8af9fc2c840a152a501cb1bb8b3bc271aa437bddee5ae0200
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates clang cmake curl libssl-dev ninja-build perl \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    curl -fsSL "https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/${LIBOQS_REF}" -o /tmp/liboqs.tar.gz; \
    echo "${LIBOQS_SHA256}  /tmp/liboqs.tar.gz" | sha256sum -c -; \
    mkdir /tmp/liboqs; tar -xzf /tmp/liboqs.tar.gz --strip-components=1 -C /tmp/liboqs; \
    cmake -S /tmp/liboqs -B /tmp/liboqs-build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/liboqs \
      -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
      -DOQS_MINIMAL_BUILD="KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87" \
      -DOQS_ENABLE_TESTS=OFF -DOQS_USE_OPENSSL=OFF; \
    cmake --build /tmp/liboqs-build --parallel 2; \
    cmake --install /tmp/liboqs-build

RUN set -eu; \
    curl -fsSL "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz" -o /tmp/openssl.tar.gz; \
    echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c -; \
    mkdir /tmp/openssl; tar -xzf /tmp/openssl.tar.gz --strip-components=1 -C /tmp/openssl; \
    cd /tmp/openssl; ./Configure --prefix=/opt/openssl --openssldir=/opt/openssl/ssl \
      --libdir=lib shared; \
    make -j2; make install_sw

RUN install -Dm644 /tmp/openssl/apps/openssl.cnf /opt/openssl/ssl/openssl.cnf

ARG IPROUTE2_SHA256=8738c804afd09f0bf756937f0c3de23117832a98d8cbbf50386cf5005cd613ce
RUN set -eu; \
    apt-get update; apt-get install -y --no-install-recommends bison flex pkg-config; \
    rm -rf /var/lib/apt/lists/*; \
    curl -fsSL https://www.kernel.org/pub/linux/utils/net/iproute2/iproute2-6.6.0.tar.xz -o /tmp/iproute2.tar.xz; \
    echo "${IPROUTE2_SHA256}  /tmp/iproute2.tar.xz" | sha256sum -c -; \
    mkdir /tmp/iproute2; tar -xJf /tmp/iproute2.tar.xz --strip-components=1 -C /tmp/iproute2; \
    cd /tmp/iproute2; make -j2

COPY pqfold_v2_cpp/CMakeLists.txt pqfold_v2_cpp/pqfold_v2.pc.in /workspace/pqfold_v2_cpp/
COPY pqfold_v2_cpp/cmake/ /workspace/pqfold_v2_cpp/cmake/
COPY pqfold_v2_cpp/include/ /workspace/pqfold_v2_cpp/include/
COPY pqfold_v2_cpp/src/ /workspace/pqfold_v2_cpp/src/
COPY pqfold_v2_cpp/third_party/ /workspace/pqfold_v2_cpp/third_party/
COPY pqfold_v2_cpp/examples/ /workspace/pqfold_v2_cpp/examples/
COPY pqfold_v2_cpp/apps/pqfold_tunnel/ /workspace/pqfold_v2_cpp/apps/pqfold_tunnel/
COPY pqfold_v2_cpp/tests/test_session_cpp.cpp /workspace/pqfold_v2_cpp/tests/test_session_cpp.cpp
COPY pqfold_v2_cpp/apps/netem_demo/fork_check.cpp /workspace/pqfold_v2_cpp/apps/netem_demo/fork_check.cpp
COPY pqfold_v2_cpp/apps/netem_demo/pqquic_bench.c /workspace/pqfold_v2_cpp/apps/netem_demo/pqquic_bench.c
RUN cmake -S /workspace/pqfold_v2_cpp -B /workspace/build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang \
      -DCMAKE_CXX_COMPILER=clang++ -DBUILD_TESTING=OFF -DPQFOLD_BUILD_FUZZERS=OFF \
      -DPQFOLD_OQS_DIR=/opt/liboqs \
    && cmake --build /workspace/build --parallel 2 --target pqfold_tunnel pqfold_v2 pqfold_v2_gate1a \
    && clang++ -std=c++20 -I/workspace/pqfold_v2_cpp/include \
      -I/workspace/pqfold_v2_cpp/src/internal -I/opt/liboqs/include \
      -I/workspace/pqfold_v2_cpp/third_party/monocypher/src \
      /workspace/pqfold_v2_cpp/apps/netem_demo/fork_check.cpp \
      /workspace/build/libpqfold_v2_gate1a.a /workspace/build/libpqfold_monocypher.a \
      -L/opt/liboqs/lib -loqs -lcrypto -o /workspace/build/pqfold_fork_check
RUN clang -std=c11 -O2 -Wall -Wextra -Werror -I/opt/openssl/include \
    /workspace/pqfold_v2_cpp/apps/netem_demo/pqquic_bench.c \
    -L/opt/openssl/lib -lssl -lcrypto -o /workspace/build/pqquic_bench

FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates iproute2 iputils-ping python3 wireguard-tools \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/liboqs/ /opt/liboqs/
COPY --from=build /opt/openssl/ /opt/openssl/
COPY --from=build /workspace/build/pqfold_tunnel /usr/local/bin/pqfold_tunnel
COPY --from=build /workspace/build/pqfold_fork_check /usr/local/bin/pqfold_fork_check
COPY --from=build /workspace/build/pqquic_bench /usr/local/bin/pqquic_bench
COPY --from=build /tmp/iproute2/tc/tc /usr/local/sbin/tc
COPY --from=build /workspace/build/libpqfold_v2.so /opt/pqfold/lib/libpqfold_v2.so
ENV PATH=/opt/openssl/bin:$PATH
ENV LD_LIBRARY_PATH=/opt/openssl/lib:/opt/liboqs/lib:/opt/pqfold/lib
RUN set -eu; openssl version; \
    openssl list -providers -provider default; \
    openssl list -kem-algorithms -provider default | grep -i ML-KEM-1024; \
    openssl list -signature-algorithms -provider default | grep -i ML-DSA-87
