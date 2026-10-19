FROM docker.io/library/python:3.12.12-slim-bookworm@sha256:2986c55feb36e6cae00fa1fefb454283e4b33f35e75ff8bdd123b134130be301
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 MLSC_ROOT=/app PYTHONPATH=/app/src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
WORKDIR /app
COPY requirements.lock pyproject.toml ./
COPY --from=wheelhouse / /wheels
RUN python -m pip install --no-index --find-links=/wheels --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock && python -m pip check && rm -rf /wheels
COPY src ./src
COPY configs ./configs
COPY schemas ./schemas
COPY experiments ./experiments
RUN useradd --uid 1000 --create-home lab
USER 1000:1000
ENTRYPOINT ["python", "-m", "mlsc_lab.container_job"]
