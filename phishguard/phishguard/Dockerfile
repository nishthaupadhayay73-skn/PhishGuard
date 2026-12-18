FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PHISHGUARD_HOST=0.0.0.0 PHISHGUARD_PORT=8000
RUN useradd --create-home --uid 10001 phish
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY web ./web
COPY samples ./samples
RUN pip install --no-cache-dir . && chown -R phish:phish /app
USER phish
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2).status==200 else 1)"
CMD ["python", "-m", "phishguard", "serve"]
