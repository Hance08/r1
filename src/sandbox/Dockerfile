FROM python:3.11-slim

RUN pip install --no-cache-dir duckdb

COPY run_query.py /app/run_query.py

WORKDIR /app

ENTRYPOINT ["python", "run_query.py"]
