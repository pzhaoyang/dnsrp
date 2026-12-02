set -u
R="$HOME/.dnrp-bin/rssh.sh"

cat > /tmp/watchconn.sh <<'REMOTE'
set -u
printf 'freesmaLL.icu\n' | sudo -S -v 2>/dev/null
sudo -n true 2>/dev/null || { echo SUDO_FAIL; exit 1; }

echo "=== 通过 fnOS web 域名请求应用页面，抓 8765 的连接来源 ==="
# 用 imedia.fnos.net 的 /app 路径请求（模拟 fnOS web 打开应用）
# 同时后台抓 8765 的新连接
(sudo -n timeout 8 tcpdump -i any -nn 'tcp port 8765' 2>/dev/null | head -20 > /tmp/tcp.log) &
sleep 1
curl -sk --max-time 6 -o /dev/null "https://imedia.fnos.net/" 2>/dev/null
# 触发应用页面
curl -sk --max-time 6 -o /dev/null "http://127.0.0.1:8765/" 2>/dev/null
sleep 8
echo "  抓到的连接:"
cat /tmp/tcp.log 2>/dev/null | head -20 | sed 's/^/    /' || echo "    (tcpdump 不可用或无流量)"
REMOTE
"$R" 'bash -s' < /tmp/watchconn.sh
