set -u
R="$HOME/.dnrp-bin/rssh.sh"

cat > /tmp/secaudit.sh <<'REMOTE'
set -u
printf 'freesmaLL.icu\n' | sudo -S -v 2>/dev/null
sudo -n true 2>/dev/null || { echo SUDO_FAIL; exit 1; }

echo "=== 1. 8765 端口监听范围 ==="
sudo -n ss -tlnp 2>/dev/null | grep ':8765' | sed 's/^/  /'

echo
echo "=== 2. 从公网域名能否直接访问管理页（无token）==="
TOK_TEST=$(curl -s --max-time 15 "http://imedia.freesmall.icu:8765/" 2>/dev/null | grep -o 'name="dnrp-auth" content="[^"]*"' | head -1)
if [ -n "$TOK_TEST" ]; then
  echo "  ⚠ 公网域名可直接拿到 token: ${TOK_TEST:0:40}..."
else
  echo "  ✓ 公网域名拿不到（可能未映射 8765）"
fi

echo
echo "=== 3. ddns detail 是否泄露明文密钥 ==="
TOK=$(curl -s --max-time 15 http://127.0.0.1:8765/ | grep -o 'name="dnrp-auth" content="[^"]*"' | sed 's/.*content="//;s/"//')
curl -s --max-time 30 -H "X-Dnrp-Auth: $TOK" "http://127.0.0.1:8765/api/ddns" 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
rows=d.get('data') or []
print(f'  DDNS 记录数: {len(rows) if isinstance(rows,list) else \"?\"}')
" 2>/dev/null

echo
echo "=== 4. 防火墙是否限制 8765 ==="
sudo -n iptables -L -n 2>/dev/null | grep -i '8765' | sed 's/^/  /' || echo "  无专门规则"
REMOTE
"$R" 'bash -s' < /tmp/secaudit.sh
