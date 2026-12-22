FROM python:3.12-slim

WORKDIR /lab

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir fastapi==0.115.0 uvicorn==0.30.6 python-jose==3.3.0
COPY lab/vulnerable_api/ /lab/

EXPOSE 8001

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
