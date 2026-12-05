#!/usr/bin/env bash
# 构建并运行 netfw_stress_demo：
#   1) ASan + LSan + UBSan（泄漏/越界/未定义行为）
#   2) TSan（数据竞争）
#
# 用法：
#   netfw/scripts/run_stress_sanitizers.sh [stress demo 参数...]
# 例如：
#   netfw/scripts/run_stress_sanitizers.sh --connections 8 --messages 5000 \
#       --producers 3 --rounds 2 --threads 8 --payload 128
set -euo pipefail

SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    sed -n '1,14p' "${SCRIPT_PATH}"
    exit 0
fi

STRESS_ARGS=("$@")
if [[ ${#STRESS_ARGS[@]} -eq 0 ]]; then
    STRESS_ARGS=(
        --connections 6
        --messages 4000
        --producers 3
        --rounds 2
        --threads 8
        --payload 128
        --heartbeat-ms 25
        --max-queued 8192
        --timeout-ms 120000
    )
fi

JOBS="$(nproc 2>/dev/null || echo 4)"
COMMON_CMAKE_ARGS=(
    -S "${ROOT}"
    -G Ninja
    -DCMAKE_BUILD_TYPE=Debug
    -DNETFW_BUILD_TESTS=OFF
    -DNETFW_BUILD_EXAMPLES=ON
    -DNETFW_ENABLE_TLS=ON
)

run_and_verify() {
    local label="$1"
    shift
    local log
    log="$(mktemp)"
    set +e
    "$@" >"${log}" 2>&1
    local status=$?
    set -e
    cat "${log}"
    if (( status != 0 )); then
        rm -f "${log}"
        return "${status}"
    fi
    local passed
    passed="$(grep -c '^\[PASS\] ' "${log}" || true)"
    if (( passed != 4 )) || ! grep -q '^executed=4 skipped=0 failed=0$' "${log}"; then
        echo "ERROR: ${label} did not execute and pass all 4 scenarios (PASS lines=${passed})" >&2
        rm -f "${log}"
        return 1
    fi
    rm -f "${log}"
}

echo "== netfw stress: ASan + LSan + UBSan =="
cmake "${COMMON_CMAKE_ARGS[@]}" \
    -B "${ROOT}/build/stress-asan-ubsan" \
    -DNETFW_SANITIZE=address,undefined >/dev/null
cmake --build "${ROOT}/build/stress-asan-ubsan" \
    --target netfw_stress_demo -j "${JOBS}"
run_and_verify "ASan + LSan + UBSan" \
    env ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:strict_init_order=1" \
        UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
        LSAN_OPTIONS="exitcode=23" \
        "${ROOT}/build/stress-asan-ubsan/examples/netfw_stress_demo" \
        "${STRESS_ARGS[@]}"

echo
echo "== netfw stress: ThreadSanitizer =="
cmake "${COMMON_CMAKE_ARGS[@]}" \
    -B "${ROOT}/build/stress-tsan" \
    -DNETFW_SANITIZE=thread >/dev/null
cmake --build "${ROOT}/build/stress-tsan" \
    --target netfw_stress_demo -j "${JOBS}"
run_and_verify "ThreadSanitizer" \
    env TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1:report_signal_unsafe=0" \
        "${ROOT}/build/stress-tsan/examples/netfw_stress_demo" \
        "${STRESS_ARGS[@]}"

echo
echo "STRESS SANITIZER MATRIX PASSED (ASan+LSan+UBSan and TSan)"
