# Environnement d'analyse de MailStone Verifier (ci/Jenkinsfile.security) :
# Ubuntu 22.04, comme les machines qui construisent les binaires publiés
# (.github/workflows/release.yml), la chaîne Go de ces binaires (directive
# « toolchain » de go.mod, contrôlée par le Jenkinsfile), vérifiée par son
# SHA-256 publié, et les en-têtes GTK 3 / WebKitGTK 4.1, pour que govulncheck
# charge le code cgo de la version Linux avec les mêmes étiquettes.
#
# Le binaire Linux publié est amd64. Sur un hôte amd64, les en-têtes sont
# installés nativement. Sur un hôte arm64, ce sont les
# en-têtes amd64 et un compilateur croisé (multiarch).
#
# L'image de base est épinglée par étiquette et empreinte (index multi-arch,
# amd64 et arm64), comme dans mailstone-signer.
# Mettre à jour les deux ensemble.
FROM ubuntu:22.04@sha256:9abcaffc92a5279fff3a6a41635c0800ea33e528425fb389658806476e7defde

# Identique à la directive « toolchain » de go.mod (sinon le Jenkinsfile échoue).
ARG GO_VERSION=1.26.10
ARG GO_SHA256_AMD64=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5
ARG GO_SHA256_ARM64=3f4227ce7b206a513e794f1393adb473a07b46e94d18bd15d1c684bbb7319797

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential pkg-config ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*

RUN set -eux; arch=$(dpkg --print-architecture); \
    if [ "$arch" = amd64 ]; then \
      apt-get update; \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libgtk-3-dev libwebkit2gtk-4.1-dev; \
    else \
      dpkg --add-architecture amd64; \
      sed -i "s/^deb /deb [arch=$arch] /" /etc/apt/sources.list; \
      for suite in jammy jammy-updates jammy-security; do \
        echo "deb [arch=amd64] http://archive.ubuntu.com/ubuntu $suite main universe" >> /etc/apt/sources.list; \
      done; \
      apt-get update; \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        gcc-x86-64-linux-gnu libc6-dev-amd64-cross libgtk-3-dev:amd64 libwebkit2gtk-4.1-dev:amd64; \
    fi; \
    rm -rf /var/lib/apt/lists/*

RUN set -eux; arch=$(dpkg --print-architecture); \
    case "$arch" in amd64) sum=$GO_SHA256_AMD64 ;; arm64) sum=$GO_SHA256_ARM64 ;; *) echo "unsupported $arch"; exit 1 ;; esac; \
    curl -fsSLo /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz"; \
    echo "${sum}  /tmp/go.tgz" | sha256sum -c -; \
    tar -C /usr/local -xzf /tmp/go.tgz; \
    rm /tmp/go.tgz

ENV PATH=/usr/local/go/bin:$PATH \
    GOTOOLCHAIN=local \
    GOFLAGS=-buildvcs=false
