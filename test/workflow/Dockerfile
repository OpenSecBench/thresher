# Batteries-included image for running the thresher workflow test.
# All scanners are installed natively — no Docker-in-Docker needed.
#
# Build:  docker build -t thresher-workflow -f test/workflow/Dockerfile .
# Run:    docker run -e OPENAI_API_KEY thresher-workflow
#
FROM golang:1.27-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    jq git curl python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*

# Semgrep
RUN pip install --break-system-packages semgrep

# Trivy
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# TruffleHog
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin

WORKDIR /src
COPY . .
RUN make build

WORKDIR /src/test/workflow
RUN chmod +x modules/*.sh run.sh

ENV THRESHER_BIN=/src/bin/thresher
ENV TRUFFLEHOG_BIN=trufflehog

ENTRYPOINT ["./run.sh"]
