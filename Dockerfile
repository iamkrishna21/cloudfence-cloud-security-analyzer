FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/cloudfence
COPY requirements.txt requirements-aws.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-aws.txt && useradd --system --create-home --uid 10001 cloudfence
COPY --chown=cloudfence:cloudfence . .
RUN mkdir -p data && chown cloudfence:cloudfence data
USER 10001:10001
EXPOSE 8000 8501
CMD ["python","-m","uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
