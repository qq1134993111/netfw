#!/usr/bin/env bash
# WSL/Linux 3-minute soak under ASan+LSan+UBSan and TSan.
#
# Every selected scenario runs in its own process with >=3 concurrent
# connections for the full --duration-seconds window. The four scenarios of
# one sanitizer suite run in parallel; runs are isolated so one scenario's
# leak/race report cannot be hidden by another.
#
# Usage (from the repository root):
#   scripts/run_soak_wsl.sh
#   scripts/run_soak_wsl.sh --duration-seconds 180 --connections 4
#   scripts/run_soak_wsl.sh --suite asan
#   scripts/run_soak_wsl.sh --suite tsan
#   scripts/run_soak_wsl.sh --backend <boost|standalone|boost162>
#
# BACKEND: boost (default), standalone Asio, or Boost 1.62 TLS / Plain TCP.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

DURATION=180
CONNECTIONS=4
SUITE=both
BACKEND=boost
BOOST162_INCLUDE="${NETFW_BOOST162_INCLUDE:-/mnt/d/DEV/boost_1_62_0}"
JOBS="$(nproc 2>/dev/null || echo 4)"

usage() {
    sed -n '1,16p' "${BASH_SOURCE[0]}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --duration-seconds)
            DURATION="$2"
            shift 2
            ;;
        --connections)
            CONNECTIONS="$2"
            shift 2
            ;;
        --suite)
            SUITE="$2"
            shift 2
            ;;
        --backend)
            BACKEND="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if ! [[ "${DURATION}" =~ ^[0-9]+$ ]] || (( DURATION == 0 )); then
    echo "--duration-seconds must be a positive integer" >&2
    exit 2
fi
if ! [[ "${CONNECTIONS}" =~ ^[0-9]+$ ]] || (( CONNECTIONS < 3 )); then
    echo "--connections must be an integer >= 3" >&2
    exit 2
fi
if [[ "${SUITE}" != "asan" && "${SUITE}" != "tsan" && "${SUITE}" != "both" ]]; then
    echo "--suite must be asan, tsan, or both" >&2
    exit 2
fi
if [[ "${BACKEND}" != "boost" && "${BACKEND}" != "standalone" && "${BACKEND}" != "boost162" ]]; then
    echo "--backend must be boost, standalone, or boost162" >&2
    exit 2
fi
if [[ "${BACKEND}" == "boost162" && ! -f "${BOOST162_INCLUDE}/boost/asio.hpp" ]]; then
    echo "Boost 1.62 headers not found; set NETFW_BOOST162_INCLUDE (default ${BOOST162_INCLUDE})" >&2
    exit 2
fi

LOG_DIR="${ROOT}/build/soak-logs"
mkdir -p "${LOG_DIR}"
SCENARIOS=(plain-stream plain-packet tls-stream tls-packet)
OVERALL_FAILURE=0

run_suite() {
    local suite="$1"
    local build_dir
    local sanitize_args=()
    local asan_options=""
    local lsan_options=""
    local ubsan_options=""
    local tsan_options=""
    local backend_args=()
    local backend_label=""
    if [[ "${BACKEND}" == "standalone" ]]; then
        backend_args=(-DNETFW_USE_STANDALONE_ASIO=ON)
        backend_label="-standalone"
    elif [[ "${BACKEND}" == "boost162" ]]; then
        backend_args=(-DNETFW_BOOST_INCLUDE_DIR="${BOOST162_INCLUDE}")
        backend_label="-boost162"
    fi

    if [[ "${suite}" == "asan" ]]; then
        build_dir="${ROOT}/build/soak${backend_label}-asan"
        sanitize_args=(-DNETFW_SANITIZE=address,undefined)
        asan_options="detect_leaks=1:halt_on_error=1:strict_init_order=1:exitcode=23:quarantine_size_mb=64"
        lsan_options="exitcode=23"
        ubsan_options="halt_on_error=1:print_stacktrace=1"
    else
        build_dir="${ROOT}/build/soak${backend_label}-tsan"
        sanitize_args=(-DNETFW_SANITIZE=thread)
        tsan_options="halt_on_error=1:second_deadlock_stack=1:report_signal_unsafe=0"
    fi

    echo
    echo "== netfw WSL soak: ${suite} (${BACKEND}) =="
    cmake -S "${ROOT}" -B "${build_dir}" -G Ninja \
        -DCMAKE_BUILD_TYPE=Debug \
        -DNETFW_BUILD_TESTS=OFF \
        -DNETFW_BUILD_EXAMPLES=ON \
        -DNETFW_ENABLE_TLS=ON \
        "${backend_args[@]}" \
        "${sanitize_args[@]}"
    cmake --build "${build_dir}" --target netfw_soak_demo -j "${JOBS}"

    local pids=()
    local scenarios_started=()
    for scenario in "${SCENARIOS[@]}"; do
        local log="${LOG_DIR}/${suite}${backend_label}-${scenario}.log"
        echo "[START] ${suite} ${scenario} connections=${CONNECTIONS} duration_seconds=${DURATION} log=${log}"
        (
            if [[ "${suite}" == "asan" ]]; then
                export ASAN_OPTIONS="${asan_options}"
                export LSAN_OPTIONS="${lsan_options}"
                export UBSAN_OPTIONS="${ubsan_options}"
            else
                export TSAN_OPTIONS="${tsan_options}"
            fi
            exec "${build_dir}/examples/netfw_soak_demo" \
                --scenario "${scenario}" \
                --connections "${CONNECTIONS}" \
                --duration-seconds "${DURATION}"
        ) >"${log}" 2>&1 &
        pids+=("$!")
        scenarios_started+=("${scenario}")
    done

    local any_failed=0
    for index in "${!pids[@]}"; do
        local pid="${pids[$index]}"
        local scenario="${scenarios_started[$index]}"
        local log="${LOG_DIR}/${suite}${backend_label}-${scenario}.log"
        local status=0
        set +e
        wait "${pid}"
        status=$?
        set -e
        local passed=0
        if grep -q '^\[PASS\] ' "${log}" && grep -q '^executed=1 skipped=0 failed=0$' "${log}"; then
            passed=1
        fi
        if (( status != 0 || passed == 0 )); then
            any_failed=1
            OVERALL_FAILURE=1
            echo "[FAIL] ${suite} ${scenario} exit=${status} (full log: ${log})"
            tail -n 12 "${log}" || true
        else
            echo "[DONE] ${suite} ${scenario} exit=0"
            tail -n 2 "${log}" | sed 's/^/        /'
        fi
    done

    if (( any_failed == 0 )); then
        echo "SOAK SUITE PASSED: ${suite} [${BACKEND}] (all 4 scenarios, >=${CONNECTIONS} connections, ${DURATION}s each)"
    fi
}

if [[ "${SUITE}" == "asan" || "${SUITE}" == "both" ]]; then
    run_suite asan
fi
if [[ "${SUITE}" == "tsan" || "${SUITE}" == "both" ]]; then
    run_suite tsan
fi

if (( OVERALL_FAILURE != 0 )); then
    echo "SOAK SANITIZER MATRIX FAILED" >&2
    exit 1
fi
echo "SOAK SANITIZER MATRIX PASSED [${BACKEND}] (ASan+LSan+UBSan and/or TSan)"
