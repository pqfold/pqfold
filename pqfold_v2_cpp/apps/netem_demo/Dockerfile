FROM ubuntu:24.04 AS build

ARG DEBIAN_FRONTEND=noninteractive
ARG LIBOQS_REF=b6689666b934f56773d43dfdcb14e42d898d7dec
ARG LIBOQS_SHA256=b8c808dd771c1252d841eac21eff7e14f047d49d5b9763fe05720c9b39335790
ARG OQSPROVIDER_VERSION=0.12.0
ARG OQSPROVIDER_SHA256=81b1362af4276cb44afc98213cf0d8caeed8b966130844847163ad3a3b54b18f

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates clang cmake curl libssl-dev ninja-build \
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
    curl -fsSL "https://codeload.github.com/open-quantum-safe/oqs-provider/tar.gz/refs/tags/${OQSPROVIDER_VERSION}" -o /tmp/oqs-provider.tar.gz; \
    echo "${OQSPROVIDER_SHA256}  /tmp/oqs-provider.tar.gz" | sha256sum -c -; \
    mkdir /tmp/oqs-provider; tar -xzf /tmp/oqs-provider.tar.gz --strip-components=1 -C /tmp/oqs-provider; \
    cmake -S /tmp/oqs-provider -B /tmp/oqs-provider-build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/opt/liboqs \
      -DCMAKE_INSTALL_PREFIX=/opt/oqs-provider; \
    cmake --build /tmp/oqs-provider-build --parallel 2; \
    mkdir -p /opt/oqs-provider/lib; \
    cp /tmp/oqs-provider-build/lib/oqsprovider.so /opt/oqs-provider/lib/

COPY pqfold_v2_cpp/CMakeLists.txt pqfold_v2_cpp/pqfold_v2.pc.in /workspace/pqfold_v2_cpp/
COPY pqfold_v2_cpp/include/ /workspace/pqfold_v2_cpp/include/
COPY pqfold_v2_cpp/src/ /workspace/pqfold_v2_cpp/src/
COPY pqfold_v2_cpp/third_party/ /workspace/pqfold_v2_cpp/third_party/
COPY pqfold_v2_cpp/examples/ /workspace/pqfold_v2_cpp/examples/
COPY pqfold_v2_cpp/apps/pqfold_tunnel/ /workspace/pqfold_v2_cpp/apps/pqfold_tunnel/
RUN cmake -S /workspace/pqfold_v2_cpp -B /workspace/build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang \
      -DCMAKE_CXX_COMPILER=clang++ -DBUILD_TESTING=OFF -DPQFOLD_BUILD_FUZZERS=OFF \
      -DPQFOLD_OQS_DIR=/opt/liboqs \
    && cmake --build /workspace/build --parallel 2 --target pqfold_tunnel pqfold_v2

FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates iproute2 iputils-ping openssl python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/liboqs/ /opt/liboqs/
COPY --from=build /opt/oqs-provider/lib/oqsprovider.so /opt/oqs-provider/lib/oqsprovider.so
COPY --from=build /workspace/build/pqfold_tunnel /usr/local/bin/pqfold_tunnel
COPY --from=build /workspace/build/libpqfold_v2.so /opt/pqfold/lib/libpqfold_v2.so
ENV LD_LIBRARY_PATH=/opt/liboqs/lib:/opt/pqfold/lib
ENV OPENSSL_MODULES=/opt/oqs-provider/lib
RUN set -eu; openssl version; \
    openssl list -providers -provider default -provider oqsprovider; \
    openssl list -kem-algorithms -provider default -provider oqsprovider | grep -i mlkem1024; \
    openssl list -signature-algorithms -provider default -provider oqsprovider | grep -i mldsa87
