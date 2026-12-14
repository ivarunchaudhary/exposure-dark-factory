FROM python:3.12-slim
WORKDIR /app
COPY . /app
RUN mkdir -p /data
ENV PORT=8080
EXPOSE 8080
CMD ["python", "-u", "server.py"]
