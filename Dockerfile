# PQ-Signal: one image for the server, the clients, the tests, the simulator
# and ProVerif. Every external component is pinned to an exact version.

ARG PYTHON_IMAGE=python:3.14-slim-bookworm

# ---------------------------------------------------------------------------
# Stage 1: build liboqs (the C library behind ML-KEM and ML-DSA) from source.
# Only the three algorithms we use are compiled in.
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS liboqs-build
ARG LIBOQS_VERSION=0.16.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake ninja-build git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${LIBOQS_VERSION} https://github.com/open-quantum-safe/liboqs.git /src/liboqs \
 && cmake -S /src/liboqs -B /src/build -GNinja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/opt/liboqs \
      -DBUILD_SHARED_LIBS=ON \
      -DOQS_USE_OPENSSL=OFF \
      -DOQS_BUILD_ONLY_LIB=ON \
      "-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_87" \
 && cmake --build /src/build \
 && cmake --install /src/build

# ---------------------------------------------------------------------------
# Stage 2: build ProVerif from its source release, command-line only (no GUI,
# so no GTK libraries are needed).
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS proverif-build
ARG PROVERIF_VERSION=2.05
RUN apt-get update \
 && apt-get install -y --no-install-recommends ocaml-nox make curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /src \
 && curl -fsSL "https://bblanche.gitlabpages.inria.fr/proverif/proverif${PROVERIF_VERSION}.tar.gz" \
    | tar xz -C /src \
 && cd "/src/proverif${PROVERIF_VERSION}" \
 && ./build -nointeract \
 && cp proverif /usr/local/bin/proverif

# ---------------------------------------------------------------------------
# Stage 3: the application image.
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS app
COPY --from=liboqs-build /opt/liboqs /opt/liboqs
COPY --from=proverif-build /usr/local/bin/proverif /usr/local/bin/proverif
ENV OQS_INSTALL_PATH=/opt/liboqs \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY . .
RUN useradd --create-home pqsignal && mkdir -p /data /state && chown -R pqsignal /app /data /state
USER pqsignal
CMD ["pytest"]
