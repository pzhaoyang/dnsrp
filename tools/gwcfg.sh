set -u
R="$HOME/.dnrp-bin/rssh.sh"

cat > /tmp/gwcfg.sh <<'REMOTE'
set -u
printf 'freesmaLL.icu\n' | sudo -S -v 2>/dev/null
sudo -n true 2>/dev/null || { echo SUDO_FAIL; exit 1; }

echo "=== 1. trim_open_gateway 进程详情 ==="
sudo -n ps aux 2>/dev/null | grep '[t]rim_open_gateway' | sed 's/^/  /'

echo
echo "=== 2. gateway 的 socket 与配置 ==="
sudo -n ls -la /run/trim_open_gateway* 2>/dev/null | sed 's/^/  /'

echo
echo "=== 3. gateway 配置里怎么找应用端口 ==="
sudo -n strings /usr/trim/bin/trim_open_gateway 2>/dev/null | grep -iE '127\.0\.0\.1|localhost|8765|appcenter.*port|getAppPort' | head -20 | sed 's/^/  /'

echo
echo "=== 4. 关键：gateway 从哪个 IP 连应用（看它的 tcp 连接）==="
GPID=$(sudo -n pgrep -f 'trim_open_gateway' | head -1)
echo "  gateway pid=$GPID"
sudo -n ss -tnp 2>/dev/null | grep "pid=$GPID" | sed 's/^/    /' || echo "    (无活动连接)"

echo
echo "=== 5. 看别的第三方应用（如 fncleankernel）监听地址做对比 ==="
sudo -n ss -tlnp 2>/dev/null | grep -E '8765|server.py' | sed 's/^/  /'
REMOTE
"$R" 'bash -s' < /tmp/gwcfg.sh
