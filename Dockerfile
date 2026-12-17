FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 BAOGATE_DATA=/data
WORKDIR /app
COPY requirements.txt /app/
RUN pip install --disable-pip-version-check --no-cache-dir -r requirements.txt && pip check
COPY server.py issuer.py oidc_login.py /app/
COPY static/ /app/static/
USER 18321:18321
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["python","-c","import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3)"]
CMD ["gunicorn","--bind=0.0.0.0:8080","--workers=1","--threads=6","--timeout=40","--worker-tmp-dir=/tmp","server:app"]
