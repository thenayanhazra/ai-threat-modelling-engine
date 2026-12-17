FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml .
COPY threat_modelling_engine threat_modelling_engine
RUN pip install --no-cache-dir .
EXPOSE 8000
USER 65532:65532
CMD ["uvicorn", "threat_modelling_engine.main:app", "--host", "0.0.0.0", "--port", "8000"]

