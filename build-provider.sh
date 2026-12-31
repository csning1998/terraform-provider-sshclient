#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

export PATH="${HOME}/.local/bin:${PATH}"

# Override distribution GOTOOLCHAIN=local to honor the go.mod toolchain directive.
export GOTOOLCHAIN=auto

readonly provider_binary="terraform-provider-sshclient"
readonly vault_proxy_identity="credential-distributor-terraform-provider-sshclient"
readonly sonar_token_path="parent-group-governance/sonarqube/ci-analysis-bot"
readonly sonar_token_field="sonarqube_ci_token"
readonly scanner_image="docker.io/sonarsource/sonar-scanner-cli:12.1.0.3225_8.0.1"
readonly sonar_host_url="${SONAR_HOST_URL:-http://127.0.0.1:9000}"

# Normalize origin project path to match GitLab CI_PROJECT_PATH_SLUG for SonarQube projectKey.
origin_project_path="$(git remote get-url origin)"
origin_project_path="${origin_project_path#*://*/}"
origin_project_path="${origin_project_path#*:}"
origin_project_path="${origin_project_path#/}"
origin_project_path="${origin_project_path%/}"
origin_project_path="${origin_project_path%.git}"
sonar_project_key="$(printf '%s' "${origin_project_path}" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9' '-' | cut -b1-63 | sed 's/^-*//;s/-*$//')"
readonly sonar_project_key

gofmt -w cmd internal sshops
golangci-lint run -c .gitlab/golangci.yml ./...

go test -race -count=1 -coverprofile=coverage.out ./...

# Skip SonarQube when the server is down, tracked sources are uncommitted, or Vault credentials are unavailable.
if ! curl -fsS --max-time 5 "${sonar_host_url}/api/system/status" 2>/dev/null | grep -q '"status":"UP"'; then
    echo "skipped: SonarQube at ${sonar_host_url} is not UP" >&2
elif [[ -n "$(git status --porcelain -- cmd internal sshops terraform example go.mod go.sum)" ]]; then
    echo "skipped: cmd, internal, sshops, terraform, example, go.mod, or go.sum contains uncommitted changes, commit them before the SonarQube analysis" >&2
elif ! command -v vault-proxy-env >/dev/null; then
    echo "skipped: vault-proxy-env is missing, run the first menu item of ./governance in parent-group-governance" >&2
elif ! sonar_token=$(proxy_env=$(vault-proxy-env "${vault_proxy_identity}") && eval "${proxy_env}" &&
    vault kv get -mount=secret -field="${sonar_token_field}" "${sonar_token_path}"); then
    echo "skipped: the Bastion Vault returned no ${sonar_token_field} at secret/${sonar_token_path}" >&2
else
    # Copy sources via podman cp without a bind mount and remove the container on exit because container config retains SONAR_TOKEN.
    scanner=""
    remove_scanner() { if [ -n "${scanner}" ]; then podman rm -f "${scanner}" >/dev/null 2>&1 || true; scanner=""; fi; }
    trap 'remove_scanner' EXIT
    trap 'remove_scanner; exit 130' INT TERM
    scanner=$(SONAR_TOKEN="${sonar_token}" podman create --network host \
        -e SONAR_HOST_URL="${sonar_host_url}" \
        -e SONAR_TOKEN \
        -e SONAR_SCANNER_OPTS="-Dsonar.projectKey=${sonar_project_key} -Dsonar.projectBaseDir=/usr/src -Dsonar.qualitygate.wait=true -Dsonar.sources=cmd,internal,sshops,terraform,example -Dsonar.exclusions=**/testdata/**,**/.terraform/**,**/*_test.go -Dsonar.tests=cmd,internal,sshops -Dsonar.test.inclusions=**/*_test.go -Dsonar.go.coverage.reportPaths=coverage.out" \
        "${scanner_image}")
    # Use tar blocking factor 1 (-b 1) because podman cp fails on trailing archive padding.
    {
        git ls-files -z --cached --others --exclude-standard -- cmd internal sshops terraform example go.mod go.sum sonar-project.properties .gitignore
        printf '%s\0' .git
        if [ -e coverage.out ]; then printf '%s\0' coverage.out; fi
    } | tar -c -b 1 --null --ignore-failed-read -T - | podman cp - "${scanner}:/usr/src"
    podman start --attach "${scanner}"
    remove_scanner
fi

mkdir -p bin
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "bin/${provider_binary}" "./cmd/${provider_binary}"
echo "built: $(pwd)/bin/${provider_binary}"
