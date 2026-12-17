FROM python:3.12-slim
WORKDIR /app
COPY . /app
RUN mkdir -p /data \
 && python -c "import os,secrets; p='/app/.exposure-export-key'; open(p,'wb').write(secrets.token_bytes(32)); os.chmod(p, 0o600)"
ENV PORT=8080
EXPOSE 8080
CMD ["python", "-u", "server.py"]
