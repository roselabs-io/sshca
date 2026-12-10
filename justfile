# Reports known vulnerabilities of the module's dependencies from the OSV
# database (osv.dev). OSV-Scanner 2.7.1 runs outside the lock over go.mod; when
# the pinned release is not on the PATH, the recipe downloads it for the
# platform and checks its SHA-256 against the release's checksum file.
audit:
    #!/usr/bin/env bash
    set -euo pipefail

    version="2.7.1"
    base="https://github.com/google/osv-scanner/releases/download/v${version}"

    os="$(uname -s)"
    arch="$(uname -m)"
    case "${arch}" in
        x86_64 | amd64) arch="amd64" ;;
        arm64 | aarch64) arch="arm64" ;;
        *) echo "audit: unsupported architecture: ${arch}" >&2; exit 1 ;;
    esac
    case "${os}" in
        Linux) ;;
        Darwin) ;;
        CYGWIN* | MINGW* | MSYS* | Windows_NT) os="windows"; ext=".exe" ;;
        *) echo "audit: unsupported operating system: ${os}" >&2; exit 1 ;;
    esac
    asset="osv-scanner_$(printf '%s' "${os}" | tr '[:upper:]' '[:lower:]')_${arch}${ext:-}"

    if command -v osv-scanner >/dev/null 2>&1; then
        installed="$(osv-scanner --version 2>/dev/null | head -n 1 | awk '{print $3}')"
        if [ "${installed}" = "${version}" ]; then
            exec osv-scanner scan source --recursive --config osv-scanner.toml .
        fi
    fi

    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp}"' EXIT

    curl --fail --silent --show-error --location --output "${tmp}/${asset}" "${base}/${asset}"
    curl --fail --silent --show-error --location --output "${tmp}/osv-scanner_SHA256SUMS" "${base}/osv-scanner_SHA256SUMS"

    expected="$(awk -v file="${asset}" '$2 == file {print $1}' "${tmp}/osv-scanner_SHA256SUMS")"
    if [ -z "${expected}" ]; then
        echo "audit: no checksum for ${asset}" >&2
        exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "${tmp}/${asset}" | awk '{print $1}')"
    else
        actual="$(shasum --algorithm 256 "${tmp}/${asset}" | awk '{print $1}')"
    fi
    if [ "${expected}" != "${actual}" ]; then
        echo "audit: SHA-256 mismatch for ${asset}" >&2
        exit 1
    fi

    chmod +x "${tmp}/${asset}"
    "${tmp}/${asset}" scan source --recursive --config osv-scanner.toml .

test:
    go test ./...

gate:
    test -z "$(gofmt -l .)"
    go vet ./...
    go test ./...

fix:
    gofmt -w .

ff:
    git diff --quiet && git diff --cached --quiet
    git switch main
    git pull --ff-only origin main

# sshca has no local stack.
up:
    @echo "sshca has no local stack"

down:
    @echo "sshca has no local stack"

logs:
    @echo "sshca has no local stack"
