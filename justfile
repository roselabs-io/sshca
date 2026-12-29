# Reports known vulnerabilities of the module's dependencies from the OSV
# database (osv.dev). OSV-Scanner 2.7.1 runs outside the lock over go.mod; when
# the pinned release is not on the PATH, the recipe downloads it for the
# platform and checks it against the SHA-256 pinned below for that asset.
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

    case "${asset}" in
        osv-scanner_darwin_amd64) expected="b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b" ;;
        osv-scanner_darwin_arm64) expected="b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3" ;;
        osv-scanner_linux_amd64) expected="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8" ;;
        osv-scanner_linux_arm64) expected="983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81" ;;
        osv-scanner_windows_amd64.exe) expected="7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800" ;;
        osv-scanner_windows_arm64.exe) expected="5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7" ;;
        *) echo "audit: no pinned checksum for ${asset}" >&2; exit 1 ;;
    esac

    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp}"' EXIT

    curl --fail --silent --show-error --location --output "${tmp}/${asset}" "${base}/${asset}"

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
