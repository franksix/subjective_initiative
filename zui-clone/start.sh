#!/data/data/com.termux/files/usr/bin/sh
# 在 Termux 中启动 ZUI.RE 首页复刻服务（监听 0.0.0.0:8899）
export PREFIX=/data/data/com.termux/files/usr
export HOME=/data/data/com.termux/files/home
export ZUI_PORT="${ZUI_PORT:-8899}"
cd "$HOME/zui-clone" || exit 1
exec >> "$HOME/zui-clone/server.log" 2>&1
exec "$PREFIX/bin/python3" server.py