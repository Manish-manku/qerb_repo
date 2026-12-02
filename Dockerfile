FROM python:3.11-slim
RUN pip install --no-cache-dir fastapi==0.115.0 uvicorn==0.30.6
COPY server.py /app/server.py
WORKDIR /app
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8008"]
