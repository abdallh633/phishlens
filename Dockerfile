# syntax=docker/dockerfile:1
# PhishLens container: offline-capable phishing email triage.
#   docker build -t phishlens .
#   docker run --rm -v "$PWD:/data" phishlens analyze /data/samples/01_m365_credential_harvest.eml --offline
#   docker run --rm -v "$PWD:/data" --env-file .env phishlens analyze /data/mail.eml
# API keys are never baked into the image: pass them at run time (--env-file / -e).

# ---- build stage: build the wheel (no compilers needed in the final image)
FROM python:3.12-slim AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-deps --wheel-dir /wheels .

# ---- runtime stage
FROM python:3.12-slim
ARG PHISHLENS_UID=10001
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8 \
    PHISHLENS_CACHE_DIR=/data/.phishlens-cache
# libmagic1: python-magic file typing; libzbar0: QR-code decoding (pyzbar)
RUN apt-get update \
 && apt-get install -y --no-install-recommends libmagic1 libzbar0 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /wheels /wheels
RUN whl="$(ls /wheels/phishlens-*.whl)" \
 && pip install --no-cache-dir "${whl}[full,ml]" \
 && rm -rf /wheels
RUN useradd --uid "${PHISHLENS_UID}" --create-home --shell /usr/sbin/nologin phishlens \n && mkdir -p /data && chown phishlens:phishlens /data
USER phishlens
WORKDIR /data
ENTRYPOINT ["phishlens"]
CMD ["--help"]
