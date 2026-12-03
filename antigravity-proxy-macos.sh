#!/bin/bash
# Launch Antigravity with DYLD_INSERT_LIBRARIES. This is not a DLL hijack.
# `open -a` drops DYLD_* variables, so the Mach-O inside the .app is executed directly.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCH="$(uname -m)"

if [ "$ARCH" = "arm64" ] || [ "$ARCH" = "aarch64" ]; then
    ARCH_DIR="macos-arm64"
elif [ "$ARCH" = "x86_64" ]; then
    ARCH_DIR="macos-x64"
else
    echo "[错误] 不支持的架构: $ARCH" >&2
    exit 1
fi

DYLIB=""
for candidate in \
    "$SCRIPT_DIR/bin/$ARCH_DIR/libantigravity_proxy.dylib" \
    "$SCRIPT_DIR/libantigravity_proxy.dylib"
do
    if [ -f "$candidate" ]; then
        DYLIB="$candidate"
        break
    fi
done

if [ -z "$DYLIB" ]; then
    echo "[错误] 未找到 $ARCH_DIR 的 libantigravity_proxy.dylib" >&2
    echo "在 Mac 上执行: cargo build --release -p macos-proxy" >&2
    echo "或从 GitHub Actions 的 macos 工件下载到 bin/$ARCH_DIR/" >&2
    exit 1
fi

if [ -z "${ANTIGRAVITY_PROXY_CONFIG:-}" ]; then
    if [ -f "$SCRIPT_DIR/bin/$ARCH_DIR/config.json" ]; then
        export ANTIGRAVITY_PROXY_CONFIG="$SCRIPT_DIR/bin/$ARCH_DIR/config.json"
    elif [ -f "$SCRIPT_DIR/config.json" ]; then
        export ANTIGRAVITY_PROXY_CONFIG="$SCRIPT_DIR/config.json"
    elif [ -f "$HOME/Library/Application Support/antigravity-proxy/config.json" ]; then
        export ANTIGRAVITY_PROXY_CONFIG="$HOME/Library/Application Support/antigravity-proxy/config.json"
    fi
fi

export DYLD_INSERT_LIBRARIES="$DYLIB${DYLD_INSERT_LIBRARIES:+:$DYLD_INSERT_LIBRARIES}"

if [ "${1:-}" = "--test" ]; then
    echo "=== Antigravity-Proxy macOS dylib 自检 ==="
    echo "架构: $ARCH"
    echo "dylib: $DYLIB"
    echo "配置: ${ANTIGRAVITY_PROXY_CONFIG:-未设置}"
    echo "这一步只把库插进临时编译的无签名程序，不启动 Antigravity。"
    bash "$SCRIPT_DIR/scripts/smoke-macos.sh" "$DYLIB"
    exit 0
fi

FOREGROUND=0
if [ "${1:-}" = "--foreground" ]; then
    FOREGROUND=1
    shift
fi

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    echo "用法: $0 [--test | --foreground] [Antigravity 可执行文件]"
    echo "默认脱离终端并立刻返回。不要用 open -a，那会丢掉 DYLD_INSERT_LIBRARIES。"
    exit 0
fi

if [ $# -gt 0 ]; then
    TARGET="$1"
    shift
else
    TARGET=""
    for candidate in \
        "/Applications/Antigravity.app/Contents/MacOS/Antigravity" \
        "$HOME/Applications/Antigravity.app/Contents/MacOS/Antigravity" \
        "/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity IDE"
    do
        if [ -x "$candidate" ]; then
            TARGET="$candidate"
            break
        fi
    done
fi

if [ -z "$TARGET" ] || [ ! -x "$TARGET" ]; then
    echo "[错误] 找不到 Antigravity 可执行文件。请传入 .app 内的 Mach-O 路径，例如:" >&2
    echo "  $0 /Applications/Antigravity.app/Contents/MacOS/Antigravity" >&2
    exit 1
fi

append_chromium_proxy_args() {
    local target="$1"
    shift
    local base
    base="$(basename "$target" | tr '[:upper:]' '[:lower:]')"
    if [ "$base" != "antigravity" ] && [ "$base" != "antigravity ide" ]; then
        return 0
    fi
    for a in "$@"; do
        case "$a" in
            --proxy-server|--proxy-server=*|--proxy-pac-url|--proxy-pac-url=*|--no-proxy-server)
                return 0
                ;;
        esac
    done
    local cfg_file="${ANTIGRAVITY_PROXY_CONFIG:-}"
    if [ -z "$cfg_file" ] || [ ! -f "$cfg_file" ] || ! command -v python3 >/dev/null 2>&1; then
        return 0
    fi
    python3 - "$cfg_file" <<'PY' 2>/dev/null || true
import json, re, sys
try:
    cfg = json.load(open(sys.argv[1], "r", encoding="utf-8-sig"))
except Exception:
    sys.exit(0)
proxy = cfg.get("proxy") or {}
host = str(proxy.get("host") or "").strip()
port = int(proxy.get("port") or 0)
ptype = str(proxy.get("type") or "socks5").strip().lower()
user = str(proxy.get("username") or proxy.get("user") or "")
pwd = str(proxy.get("password") or proxy.get("pass") or "")
rules_cfg = (cfg.get("proxy_rules") or {}).get("routing") or {}
if port <= 0 or not host:
    sys.exit(0)
if rules_cfg.get("enabled", True) and str(rules_cfg.get("default_action", "proxy")).lower() == "direct":
    sys.exit(0)
is_http = ptype in ("http", "https")
if not is_http and (user or pwd):
    sys.exit(0)
scheme = "http" if is_http else "socks5"
if ":" in host and not host.startswith("["):
    host = f"[{host}]"
bypass = ["<local>"]
if rules_cfg.get("enabled", True) and rules_cfg.get("use_default_private", True):
    bypass.extend(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"])
safe = re.compile(r"^[A-Za-z0-9.*:/\[\]_-]{1,253}$")
if rules_cfg.get("enabled", True):
    for r in (rules_cfg.get("rules") or []):
        if str(r.get("action", "")).lower() != "direct":
            continue
        for k in ("domains", "ip_cidrs_v4", "ip_cidrs_v6"):
            for item in (r.get(k) or []):
                s = str(item).strip()
                if safe.match(s) and s not in bypass:
                    bypass.append(s)
print(f"--proxy-server={scheme}://{host}:{port}")
print("--proxy-bypass-list=" + ";".join(bypass))
PY
}

EXTRA_ARGS=()
while IFS= read -r line; do
    [ -n "$line" ] && EXTRA_ARGS+=("$line")
done < <(append_chromium_proxy_args "$TARGET" "$@")

if [ "$FOREGROUND" -eq 1 ]; then
    echo "[启动] 前台运行: $TARGET ${EXTRA_ARGS[*]}"
    exec "$TARGET" "$@" "${EXTRA_ARGS[@]}"
fi

LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/antigravity-proxy"
mkdir -p "$LOG_DIR"
if command -v setsid >/dev/null 2>&1; then
    setsid nohup "$TARGET" "$@" "${EXTRA_ARGS[@]}" >>"$LOG_DIR/launch.log" 2>&1 < /dev/null &
else
    nohup "$TARGET" "$@" "${EXTRA_ARGS[@]}" >>"$LOG_DIR/launch.log" 2>&1 < /dev/null &
fi
echo "[启动] 已在后台运行: $TARGET (PID $!)"
echo "[启动] 若日志没有 “dylib 已加载”，多半是签名的 Hardened Runtime 拒绝了插入。"
echo "[启动] 说明见 使用说明_macOS.md。输出追加到 $LOG_DIR/launch.log"
