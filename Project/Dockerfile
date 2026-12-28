FROM python:3.13-slim

WORKDIR /app
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1

# Libraries first, so a code change does not reinstall them
COPY requirements.lock.txt .
RUN pip install --no-cache-dir -r requirements.lock.txt

COPY . .

EXPOSE 8000
CMD ["chainlit", "run", "app/agent/app.py", "--host", "0.0.0.0", "--port", "8000", "--headless"]
