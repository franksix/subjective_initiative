#!/system/bin/sh
# ZUI.RE 热点域名网关（si.com）—— 开机自启（Magisk service.d）
# 1) 确保 8899 复刻站后台（未运行时兜底启动）
# 2) 启动 root 网关：80/443 反向代理 + 53->5354 DNS 重定向（si.com 解析到热点网关 IP）
GDIR=/data/adb/zui_hotspot
P=/data/data/com.termux/files/usr
PY=$P/bin/python3
LOG=$GDIR/gateway.log
PIDF=$GDIR/gateway.pid
SITE=/data/data/com.termux/files/home/zui-clone

export LD_LIBRARY_PATH=$P/lib
export PREFIX=$P
export HOME=/data/data/com.termux/files/home
export PATH=/system/bin:/system/xbin:$P/bin
export ZUI_HOTSPOT_IF=wlan2
export ZUI_HTTPS_PORT=443
export ZUI_HTTP_PORT=80
export ZUI_DNS_PORT=5354
export ZUI_BACKEND_PORT=8899

# 等待系统启动完成
while [ "$(getprop sys.boot_completed)" != "1" ]; do sleep 2; done
sleep 10

ensure_backend() {
  curl -s -m 3 -o /dev/null http://127.0.0.1:8899/ 2>/dev/null && return
  if [ -f "$SITE/server.py" ]; then
    cd "$SITE" || return
    nohup "$PY" server.py >> "$SITE/server.log" 2>&1 &
    cd / || true
    sleep 1
  fi
}

ensure_gateway() {
  OLD=""
  [ -f "$PIDF" ] && OLD=$(cat "$PIDF" 2>/dev/null)
  if [ -n "$OLD" ] && kill -0 "$OLD" 2>/dev/null; then
    return
  fi
  nohup "$PY" "$GDIR/hotspot_gateway.py" >> "$LOG" 2>&1 &
  echo $! > "$PIDF"
  sleep 1
}

ensure_backend
ensure_gateway

while true; do
  sleep 30
  ensure_backend
  ensure_gateway
done