# NetGuard AI - Multi-stage Docker Build
# Optimized for production deployment

FROM python:3.11-slim as base

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    libc6-dev \
    libpcap-dev \
    tcpdump \
    iptables \
    net-tools \
    curl \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Create app user
RUN groupadd -r netguard && useradd -r -g netguard netguard

# Create app directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Development stage
FROM base as development

# Install development dependencies
RUN pip install --no-cache-dir \
    pytest \
    pytest-asyncio \
    black \
    flake8 \
    mypy \
    ipython \
    jupyter

# Copy source code
COPY . .

# Change ownership
RUN chown -R netguard:netguard /app

# Switch to app user
USER netguard

# Expose ports
EXPOSE 8000 8080

# Development command
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]

# Production stage
FROM base as production

# Copy only necessary files
COPY api/ ./api/
COPY ml_pipeline/ ./ml_pipeline/
COPY database/ ./database/
COPY models/ ./models/
COPY processed/ ./processed/

# Create required directories
RUN mkdir -p /app/logs /app/data /app/models /app/processed

# Change ownership
RUN chown -R netguard:netguard /app

# Switch to app user
USER netguard

# Health check
HEALTHCHECK --interval=30s --timeout=30s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/health || exit 1

# Expose port
EXPOSE 8000

# Production command
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]