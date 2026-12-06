FROM python:3.12-slim
RUN useradd -u 10001 -m appuser
WORKDIR /app
COPY app.py .
USER 10001
CMD ["python3", "-u", "app.py"]
