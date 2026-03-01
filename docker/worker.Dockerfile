FROM golang:1.24-bookworm AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 go build \
    -ldflags "-X main.Version=${VERSION} -X main.GitCommit=${GIT_COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o dist/strata-worker ./worker/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl unzip python3 python3-pip python3-venv ca-certificates gnupg lsb-release \
    && rm -rf /var/lib/apt/lists/*

# Packer
RUN curl -fsSL https://releases.hashicorp.com/packer/1.12.0/packer_1.12.0_linux_amd64.zip -o /tmp/packer.zip \
    && unzip /tmp/packer.zip -d /usr/local/bin/ && rm /tmp/packer.zip

# Ansible
RUN python3 -m venv /opt/ansible && /opt/ansible/bin/pip install ansible
ENV PATH="/opt/ansible/bin:${PATH}"

# Syft
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Grype
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# AWS CLI v2
RUN curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o /tmp/awscli.zip \
    && unzip /tmp/awscli.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/awscli.zip

COPY --from=build /app/dist/strata-worker /usr/local/bin/strata-worker
COPY packer/ /app/packer/
COPY ansible/ /app/ansible/
COPY scripts/ /app/scripts/
COPY worker/exceptions.json /app/worker/exceptions.json
WORKDIR /app
ENTRYPOINT ["strata-worker"]
