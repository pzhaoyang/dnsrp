set -u
R="$HOME/.dnrp-bin/rssh.sh"

cat > /tmp/fnappurl.sh <<'REMOTE'
set -u
printf 'freesmaLL.icu\n' | sudo -S -v 2>/dev/null
sudo -n true 2>/dev/null || { echo SUDO_FAIL; exit 1; }
TOK=$(curl -s --max-time 15 http://127.0.0.1:8765/ | grep -o 'name="dnrp-auth" content="[^"]*"' | sed 's/.*content="//;s/"//')

echo "=== 1. fnOS appcenter 里 dnsrp 的入口信息 ==="
sudo -n -u postgres psql -d appcenter -A -F' | ' -c \
  "select app_name, version, status from app where app_name='dnsrp';" 2>/dev/null | sed 's/^/  /'

echo
echo "=== 2. fnOS 应用网关进程（负责代理应用到 8765）==="
sudo -n ps aux 2>/dev/null | grep -iE 'gateway|proxy|appcenter|nginx' | grep -v grep | awk '{print "  " $1, $11, $12, $13}' | head -15 | sed 's/^/  /'

echo
echo "=== 3. 当前所有连到 8765 的连接（含来源IP）==="
sudo -n ss -tnp 2>/dev/null | grep ':8765' | sed 's/^/  /' || echo "  (无活动连接)"

echo
echo "=== 4. 模拟 fnOS web 网关从本机访问应用 ==="
curl -s -o /dev/null -w '  127.0.0.1:8765 -> %{http_code}\n' --max-time 10 http://127.0.0.1:8765/ 2>&1
REMOTE
"$R" 'bash -s' < /tmp/fnappurl.sh
