FROM python:3.10-slim

WORKDIR /app

# Install system dependencies if required by any native ML packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Initialize required packages and empty directories
RUN python run.py --help > /dev/null 2>&1 || true

EXPOSE 8000

CMD ["python", "run.py", "--port", "8000"]
