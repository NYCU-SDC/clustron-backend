SHELL := /bin/bash

GREEN = \033[0;32m
BLUE = \033[0;34m
RED = \033[0;31m
NC = \033[0m

LDAP_CERT_DIR ?= .deploy/local/certs
LDAP_CERT_SANS ?= ldap localhost

.PHONY: all run build test test-pynq gen gen_ldaps_ca clear slurm-up slurm-down slurm-token

all: build

run:
	@echo -e ":: $(GREEN)Starting backend...$(NC)"
	@echo -e "-> Downloading go dependencies..."
	@go mod download \
		|| (echo -e "-> $(RED) Failed to download go dependencies$(NC)" && exit 1)
	@echo -e "-> Starting depending services..."
	@docker compose -f ./.deploy/local/compose.yaml up -d --wait \
		|| (echo -e "  -> $(RED)Depending services start failed.$(NC)" && exit 1)
	@(exec 3<>/dev/tcp/localhost/6820) 2>/dev/null \
		|| echo -e "  -> $(RED)Warning:$(NC) local Slurm cluster not reachable on :6820. Slurm-dependent operations return HTTP 503 until Slurm is available. Run 'make slurm-up' first if you need them."
	@make gen
	@echo -e "-> starting backend..."
	@go build -o bin/backend cmd/backend/main.go && \
		DEBUG=true ./bin/backend \
		&& (echo -e "==> $(BLUE)Successfully shout down backend$(NC)") \
		|| (echo -e "==> $(RED)Backend failed to start $(NC)" && exit 1)

build: gen
	@echo -e ":: $(GREEN)Building backend...$(NC)"
	@echo -e "  -> Building backend binary..."
	@go build -o bin/backend cmd/backend/main.go && echo -e "==> $(BLUE)Build completed successfully$(NC)" || (echo -e "==> $(RED)Build failed$(NC)" && exit 1)

test: gen
	@echo -e ":: $(GREEN)Running tests...$(NC)"
	@go test -cover ./... && echo -e "==> $(BLUE)All tests passed$(NC)" || (echo -e "==> $(RED)Tests failed$(NC)" && exit 1)

PYNQ_GATEWAY_ROLE := internal/ansible/ansible/roles/pynq_gateway

test-pynq:
	@echo -e ":: $(GREEN)Running PYNQ gateway script tests...$(NC)"
	@PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s $(PYNQ_GATEWAY_ROLE)/tests -v && echo -e "==> $(BLUE)All tests passed$(NC)" || (echo -e "==> $(RED)Tests failed$(NC)" && exit 1)

gen:
	@echo -e ":: $(GREEN)Generating schema and code...$(NC)"
	@echo -e "  -> Running schema creation script..."
	@./scripts/create_full_schema.sh || (echo -e "  -> $(RED)Schema creation failed$(NC)" && exit 1)
	@echo -e "  -> Generating SQLC code..."
	@sqlc generate || (echo -e "  -> $(RED)SQLC generation failed$(NC)" && exit 1)
	@echo -e "  -> Generating Casbin Policyfile..."
	@./scripts/create_full_policy.sh || (echo -e "  -> $(RED)Policyfile generation failed$(NC)" && exit 1)
	@echo -e "  -> Running go generate..."
	@mockery
	@echo -e "==> $(BLUE)Generation completed$(NC)"

gen_ldaps_ca:
	@echo -e ":: $(GREEN)Generating LDAP certificates...$(NC)"
	@./scripts/create_ldap_certs.sh $(LDAP_CERT_DIR) $(LDAP_CERT_SANS) \
		|| (echo -e "==> $(RED)Certificate generation failed$(NC)" && exit 1)
	@echo -e "==> $(BLUE)Certificates written to $(LDAP_CERT_DIR)$(NC)"

clear:
	@echo -e ":: $(GREEN)Cleaning up...$(NC)"
	@echo -e "  -> Stopping and removing depending services..."
	@docker compose -f ./.deploy/local/compose.yaml down -v --remove-orphans \
		|| (echo -e "  -> $(RED)Failed to remove depending services$(NC)" && exit 1)
	@echo -e "  -> Removing backend binary..."
	@rm -rf bin/
	@echo -e "==> $(BLUE)Cleanup completed$(NC)"

TARGET ?= ./cmd/backend/main.go
IGNORE_PKGS ?= go.uber.org/zap, go.opentelemetry.io/otel, github.com/google/uuid, regexp, strings, net/url, fmt, ssh, net/http, github.com/NYCU-SDC/summer/pkg/log, github.com/NYCU-SDC/summer/pkg/problem, github.com/NYCU-SDC/summer/pkg/database, strconv
FOCUS ?=
EXTRA_FLAGS ?= -nointer

flow-chart:
	@echo -e ":: $(GREEN)Generating call graph with go-callvis...$(NC)"
	@echo -e "  -> Analyzing target: $(BLUE)$(TARGET)$(NC)..."
	@if [ -n "$(FOCUS)" ]; then \
		echo -e "  -> Focusing on package: $(BLUE)$(FOCUS)$(NC)..."; \
		go-callvis -focus $(FOCUS) -ignore "$(IGNORE_PKGS)" $(EXTRA_FLAGS) $(TARGET) || (echo -e "  -> $(RED)Execution failed$(NC)" && exit 1); \
	else \
		go-callvis -ignore "$(IGNORE_PKGS)" $(EXTRA_FLAGS) $(TARGET) || (echo -e "  -> $(RED)Execution failed$(NC)" && exit 1); \
	fi
	@echo -e "==> $(BLUE)Call graph generation finished$(NC)"

# ---- Local Dockerized Slurm cluster (.deploy/local/slurm) ----
SLURM_USER ?= root

slurm-up:
	@./.deploy/local/slurm/deploy.sh

slurm-down:
	@./.deploy/local/slurm/cleanup.sh

slurm-token:
	@./.deploy/local/slurm/mint-token.sh $(or $(SLURM_USER),root) $(or $(SLURM_LIFESPAN),3600)
