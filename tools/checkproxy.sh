set -u
R="$HOME/.dnrp-bin/rssh.sh"

cat > /tmp/checkproxy.sh <<'REMOTE'
set -u
printf 'freesmaLL.icu\n' | sudo -S -v 2>/dev/null
sudo -n true 2>/dev/null || { echo SUDO_FAIL; exit 1; }

echo "=== 1. fnOS 应用反代配置里 8765 怎么被代理 ==="
sudo -n grep -rln '8765' /usr/trim/nginx/conf/ /usr/trim/etc/ 2>/dev/null | head -10 | sed 's/^/  /'

echo
echo "=== 2. nginx 里 dnsrp 相关 location ==="
sudo -n grep -rn -B2 -A8 'dnsrp' /usr/trim/nginx/conf/ 2>/dev/null | head -40 | sed 's/^/  /'

echo
echo "=== 3. 从 127.0.0.1 访问 8765 是否正常 ==="
curl -s -o /dev/null -w '  localhost:8765 -> HTTP %{http_code}\n' --max-time 10 http://127.0.0.1:8765/ 2>&1

echo
echo "=== 4. 从 fnOS web 域名路径访问（模拟）==="
curl -sk -o /dev/null -w '  imedia.fnos.net/app/dnsrp -> HTTP %{http_code}\n' \
  --max-time 10 https://imedia.fnos.net/ 2>&1

echo
echo "=== 5. 检查 fnOS 是用 127.0.0.1 还是局域网IP 代理应用 ==="
# 看连接 8765 的来源 IP
sudo -n ss -tnp 2>/dev/null | grep ':8765' | head -10 | sed 's/^/  /'
REMOTE
"$R" 'bash -s' < /tmp/checkproxy.sh
