set -u
R="$HOME/.dnrp-bin/rssh.sh"

cat > /tmp/uidhdr.sh <<'REMOTE'
set -u
printf 'freesmaLL.icu\n' | sudo -S -v 2>/dev/null
sudo -n true 2>/dev/null || { echo SUDO_FAIL; exit 1; }

echo "=== 1. 看网关进程收到的请求头里有没有 x-nas-uid ==="
# 临时给 8765 加一个请求日志需要改代码，先用 tcpdump 抓经过网关的请求
# 换个方式：看 fnOS 前端怎么调应用（appcenter 配置里 app 的 url 类型）
sudo -n -u postgres psql -d appcenter -A -F' | ' -c \
  "select column_name from information_schema.columns where table_name='app' limit 30;" 2>/dev/null | sed 's/^/  /'

echo
echo "=== 2. 网关相关环境变量/启动参数 ==="
sudo -n cat /proc/4875/cmdline 2>/dev/null | tr '\0' ' ' | sed 's/^/  /'; echo

echo
echo "=== 3. 关键验证：x-nas-uid 是不是网关注入的（strings 上下文）==="
sudo -n strings /usr/trim/bin/trim_open_gateway 2>/dev/null | grep -oE '.{0,60}x-nas-uid.{0,80}' | head -5 | sed 's/^/  /'
REMOTE
"$R" 'bash -s' < /tmp/uidhdr.sh
