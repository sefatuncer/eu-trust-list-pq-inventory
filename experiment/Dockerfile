# Verifiers for the PQ signing experiment: xmlsec1 1.3.13 built against OpenSSL 3.5 twice, with the default options
# (/usr/local) and with its experimental ML-DSA support (/opt/xmlsec1-ml-dsa), and DSS 6.5.1.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential pkg-config libxml2-dev libxslt1-dev libssl-dev openssl ca-certificates curl \
      openjdk-21-jdk-headless maven \
 && rm -rf /var/lib/apt/lists/*
ARG XMLSEC=1.3.13
# SHA-256 of the release tarball, whose OpenPGP signature verifies with key 00FDD6A7DFB81C88F34B9BF0E63ECDEF9E1D829E
ARG XMLSEC_SHA256=7e500061eed734c55d74c786998e7562e55b1aaa72a2dff8ce3130b4c5b832d5
RUN curl -fsSLO https://www.aleksey.com/xmlsec/download/xmlsec1-$XMLSEC.tar.gz \
 && echo "$XMLSEC_SHA256  xmlsec1-$XMLSEC.tar.gz" | sha256sum -c - \
 && tar xzf xmlsec1-$XMLSEC.tar.gz && cd xmlsec1-$XMLSEC \
 && ./configure --disable-crypto-dl --without-nss --without-gnutls --without-gcrypt \
 && make -j"$(nproc)" && make install && ldconfig \
 && make distclean \
 && ./configure --prefix=/opt/xmlsec1-ml-dsa --enable-ml-dsa --disable-crypto-dl --without-nss --without-gnutls --without-gcrypt \
 && make -j"$(nproc)" && make install && cd / && rm -rf xmlsec1-$XMLSEC*
COPY dss /opt/dss
RUN cd /opt/dss && mvn -B -q package dependency:copy-dependencies -DoutputDirectory=target/lib
