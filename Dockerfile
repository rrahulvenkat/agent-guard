# Use official slim Python image to minimize container attack surface
FROM python:3.11-slim

# Prevent Python from writing .pyc files and enable unbuffered stdout/stderr for real-time logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Create a dedicated non-root user and group (NIST Least Privilege)
RUN groupadd -r agentgroup && useradd -r -g agentgroup agentuser

WORKDIR /app

# Install dependencies first to leverage Docker layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project source code
COPY manifest.yaml main.py detect.py agent_llm.py demo_data.py llm_config.py ./
COPY guard/ ./guard/

# Create logs directory and assign ownership solely to the non-root user
RUN mkdir -p /app/logs && chown -R agentuser:agentgroup /app

# Drop root privileges
USER agentuser

# The signing key is supplied at run time, never baked into the image:
#   docker run -it --rm -e AGENTGUARD_SIGNING_KEY=<random 32+ byte value> agent-guard:v1.1
# Default command runs the deterministic simulation
CMD ["python", "main.py"]
