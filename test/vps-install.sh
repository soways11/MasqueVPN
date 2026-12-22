#!/bin/sh
# sh test/vps-install.sh dist/masquevpn-vps.tar.gz
# Запускаем установщик только в одноразовом контейнере без внешней сети.
set -eu
archive=$(realpath "${1:-dist/masquevpn-vps.tar.gz}")
test -f "$archive"
docker run --rm -i --network none -v "$archive:/vps.tar.gz:ro" debian:trixie-slim bash -se <<'CONTAINER'
set -eu
mkdir -p /etc/systemd/system
for util in sleep systemctl journalctl; do
    printf '#!/bin/sh\necho "сертификат получен"\n' > "/usr/local/bin/$util"
    chmod +x "/usr/local/bin/$util"
done
tar xzf /vps.tar.gz -C /tmp
cd /tmp/masquevpn-vps
case "$(uname -m)" in
    x86_64) bin=./vpnserver-amd64 ;;
    aarch64) bin=./vpnserver-arm64 ;;
esac
printf '{"server":"exit.test:443","auth_key":"%s"}\n' "$("$bin" genkey)" >/tmp/relay.json
cfg=/etc/masquevpn/server.json
trap 'tail -30 /tmp/result' ERR

# Прямой выход без маршрута IPv6 должен остановиться до изменения системы.
if MASQUEVPN_YES=1 sh install.sh exit.test admin@vpn.test --production > /tmp/result 2>&1; then exit 1; fi
grep -q 'нет маршрута IPv6' /tmp/result
test ! -e "$cfg"
test ! -e /usr/local/bin/vpnserver

# Ввод из файла предназначен только для профиля выхода.
if MASQUEVPN_YES=1 sh install.sh --upstream-quic - </tmp/relay.json >/tmp/result 2>&1; then exit 1; fi
grep -q 'Передайте значение' /tmp/result
test ! -e "$cfg"

# Эмуляция терминала. Неверный домен и шаблонный email запрашиваются повторно.
printf 'https://vpn.test\nvpn.test\nme@example.com\nadmin+vpn@vpn.test\ny\n%s\ny\n' "$(cat /tmp/relay.json)" |
    script -qec 'sh install.sh --production --ports 443' /dev/null > /tmp/result
test "$(grep -o 'Введите домен' /tmp/result | wc -l)" = 2
test "$(grep -o 'Введите почту' /tmp/result | wc -l)" = 2
grep -q 'Настроить выход' /tmp/result
grep -q 'Вставьте VPN-ссылку' /tmp/result
grep -q 'Продолжить?' /tmp/result
grep -Fq '"email": "admin+vpn@vpn.test"' "$cfg"
grep -Fq '"vpn.test"' "$cfg"
grep -q '"pool6"' "$cfg"
grep -q '"pool4"' "$cfg"
sh diag.sh >/dev/null
grep -Fxq 'домен: vpn.test' diag.log
echo 'OK: ввод домена и почты, IPv6 через QUIC, диагностика'

# Обновление IPv4-установки без почты и без --ipv6.
sha256sum /etc/masquevpn/{client-first.link,clients.json,relay.json} >/tmp/keys
sed -i '/"pool6":/d' "$cfg"
MASQUEVPN_YES=1 sh install.sh vpn.test --production </dev/null >/tmp/result 2>&1
grep -q '"pool6"' "$cfg"
grep -Fq '"email": "admin+vpn@vpn.test"' "$cfg"
sha256sum "$cfg" >>/tmp/keys
MASQUEVPN_YES=1 sh install.sh vpn.test --ipv6 --production </dev/null >/tmp/result 2>&1
sha256sum -c /tmp/keys

# С готовым сертификатом запрашивается только домен. Проверяем отмену.
mv /etc/masquevpn /tmp/old-config
cat > /usr/local/bin/ss <<'MOCK'
#!/bin/sh
if [ "$1" = -lntpH ]; then echo 'LISTEN 0 511 *:443 *:* users:(("nginx",pid=1,fd=7))'; fi
MOCK
chmod +x /usr/local/bin/ss
if printf 'entry.test\n' | script -qec 'sh install.sh --production' /dev/null > /tmp/result; then exit 1; fi
grep -q 'TCP/443 занят' /tmp/result
if grep -q 'Введите почту' /tmp/result; then exit 1; fi
touch /tmp/cert.pem /tmp/key.pem
if printf 'entry.test\nn\n' | script -qec 'sh install.sh --cert /tmp/cert.pem --key /tmp/key.pem --upstream-quic /tmp/relay.json' /dev/null > /tmp/result; then exit 1; fi
grep -q 'Введите домен' /tmp/result
grep -q 'отменено' /tmp/result
if grep -q 'Введите почту' /tmp/result; then exit 1; fi
test ! -e "$cfg"
echo 'OK: готовый сертификат, отмена'
CONTAINER
