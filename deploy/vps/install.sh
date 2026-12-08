#!/bin/sh
# Установка сервера masquevpn.
#
#   sudo ./install.sh ВАШ.ДОМЕН почта@пример.рф [--production]
#
#       Свой сертификат: masquevpn занимает 443 и по UDP (туннель), и по TCP
#       (проверка Let's Encrypt и обычный HTTPS). По умолчанию выдача идёт
#       на STAGING: лимиты мягкие, сертификат невалидный, но проверяется
#       весь путь. Убедившись, повторить с --production.
#
#   sudo ./install.sh ВАШ.ДОМЕН --cert /путь/fullchain.pem --key /путь/privkey.pem
#
#       Рядом с чужим веб-сервером. TCP/443 остаётся за ним, masquevpn берёт
#       только UDP и готовый сертификат из файлов. Обновление
#       сертификата подхватывается без перезапуска.
#
#   --ports 8443,2053,2083   свои UDP-порты: первый — основной, остальные —
#                            запасные, клиент перебирает их сам, если
#                            провайдер режет основной
#   --ports default          стандартный набор: 443 8443 2053 2083 2087 2096
#
#       Без --ports новая установка берёт стандартный набор (занятые порты
#       из него пропускаются), а обновление оставляет порты как были.
#   --socks-port 1080       TCP-порт SOCKS5 (при первой установке)
#   --upstream-socks ФАЙЛ   конфиг выхода с другого сервера (или "-" для stdin)
#   --direct-egress         убрать ранее настроенный выход через SOCKS5
#
# Скрипт ничего не делает молча и до первого изменения проверяет то, на чём
# установка обычно и спотыкается: права, архитектуру, занятые порты и A-запись
# домена. Упереться в понятную ошибку дешевле, чем разбираться потом по журналу.
set -eu

DOMAIN=""
EMAIL=""
MODE="staging"
CERT=""
KEY=""
COVER=""
PORTS_ARG=""
SOCKS_PORT=""
UPSTREAM_FILE=""
EGRESS=keep
DEFAULT_PORTS="443 8443 2053 2083 2087 2096"

while [ $# -gt 0 ]; do
    case "$1" in
        --production) MODE="--production" ;;
        --cover) COVER="${2:-}"; shift ;;
        --ports) PORTS_ARG="${2:-}"; [ -n "$PORTS_ARG" ] || { echo "--ports: нужен список или default" >&2; exit 2; }; shift ;;
        --socks-port) SOCKS_PORT="${2:-}"; [ -n "$SOCKS_PORT" ] || { echo "--socks-port: нужен TCP-порт" >&2; exit 2; }; shift ;;
        --upstream-socks)
            [ "$EGRESS" = keep ] && [ -n "${2:-}" ] || { echo "--upstream-socks: нужен файл; укажите один режим выхода" >&2; exit 2; }
            UPSTREAM_FILE="$2"; EGRESS=proxy; shift ;;
        --direct-egress)
            [ "$EGRESS" = keep ] || { echo "укажите один режим выхода" >&2; exit 2; }
            EGRESS=direct ;;
        --cert) CERT="${2:-}"; shift ;;
        --key)  KEY="${2:-}";  shift ;;
        -*) echo "неизвестный ключ: $1" >&2; exit 2 ;;
        *)
            if [ -z "$DOMAIN" ]; then DOMAIN="$1"
            elif [ -z "$EMAIL" ]; then EMAIL="$1"
            fi
            ;;
    esac
    shift
done

die() { echo "ОШИБКА: $*" >&2; exit 1; }
say() { echo "==> $*"; }

# Полный путь к себе: подсказки печатают именно его. Скрипт запускают из
# распакованного архива (sudo sh /tmp/masquevpn-vps/install.sh ...), и короткое
# "sudo sh install.sh" из подсказки не работает — его копируют и получают
# "No such file or directory", уже не помня, куда распаковали.
here=$(cd "$(dirname "$0")" && pwd)
self="sudo sh $here/install.sh"

[ -n "$DOMAIN" ] || die "не задан домен.  Запуск: $self ВАШ.ДОМЕН почта@пример.рф [--production]
     либо рядом с чужим веб-сервером:
     $self ВАШ.ДОМЕН --cert /путь/fullchain.pem --key /путь/privkey.pem"
[ "$(id -u)" = "0" ] || die "нужен root: $self ..."

# Режим определяется тем, дали ли готовый сертификат.
if [ -n "$CERT" ] || [ -n "$KEY" ]; then
    OWN_CERT=yes
    [ -n "$CERT" ] && [ -n "$KEY" ] || die "--cert и --key задаются вместе"
    [ -f "$CERT" ] || die "нет файла сертификата: $CERT"
    [ -f "$KEY" ]  || die "нет файла ключа: $KEY"
else
    OWN_CERT=no
    [ -n "$EMAIL" ] || die "не задана почта (на неё Let's Encrypt шлёт письма об истечении)"
fi

# ---------- архитектура ----------
case "$(uname -m)" in
    x86_64|amd64)  BIN=vpnserver-amd64 ;;
    aarch64|arm64) BIN=vpnserver-arm64 ;;
    *) die "архитектура $(uname -m) не поддерживается этим пакетом (есть amd64 и arm64)" ;;
esac
[ -f "$here/$BIN" ] || die "рядом со скриптом нет $BIN"
say "архитектура $(uname -m), беру $BIN"

# ---------- порты ----------
# Портов несколько: основной и запасные. Провайдеры режут UDP по номеру
# порта (у одного из наших клиентов не проходил UDP/443 целиком), и клиент
# в таком случае сам переходит на следующий порт из списка.
EXISTING_CFG=""
for c in /etc/masquevpn/server.json /etc/govpn/server.json; do
    if [ -f "$c" ]; then EXISTING_CFG="$c"; break; fi
done

# PORT_MODE: set — задано явно списком, default — стандартный набор (явно или
# на новой установке), keep — обновление без --ports, порты как в конфигурации.
if [ -n "$PORTS_ARG" ]; then
    if [ "$PORTS_ARG" = "default" ]; then
        PORT_LIST="$DEFAULT_PORTS"; PORT_MODE=default
    else
        PORT_LIST=$(echo "$PORTS_ARG" | tr ',;' '  ')
        PORT_MODE=set
    fi
elif [ -n "$EXISTING_CFG" ]; then
    PORT_LIST=$("$here/$BIN" ports -config "$EXISTING_CFG" 2>/dev/null) ||
        die "не удалось прочитать порты из $EXISTING_CFG — проверьте её: $here/$BIN -config $EXISTING_CFG -check"
    PORT_MODE=keep
else
    PORT_LIST="$DEFAULT_PORTS"; PORT_MODE=default
fi

seen=" "
for p in $PORT_LIST; do
    case "$p" in ''|*[!0-9]*) die "--ports: «$p» — не номер порта" ;; esac
    [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "--ports: $p — порт должен быть от 1 до 65535"
    case "$seen" in *" $p "*) die "--ports: порт $p указан дважды" ;; esac
    seen="$seen$p "
done

# udp_owner ПОРТ — кто слушает UDP-порт (пусто — никто). Свой же прежний
# сервер (vpnserver) при обновлении помехой не считается.
udp_owner() {
    command -v ss >/dev/null 2>&1 || return 0
    ss -lnupH "( sport = :$1 )" 2>/dev/null | sed -n 's/.*users:((\("[^"]*"\).*/\1/p' | tr -d '"' | head -1
}
FREE=""
for p in $PORT_LIST; do
    owner=$(udp_owner "$p")
    if [ -z "$owner" ] || [ "$owner" = "vpnserver" ]; then
        FREE="$FREE $p"
        continue
    fi
    if [ "$PORT_MODE" = "default" ]; then
        echo "ПРЕДУПРЕЖДЕНИЕ: UDP/$p занят ($owner) — пропускаю его" >&2
    else
        die "UDP/$p занят ($owner). Освободите его или выберите другие: --ports 8443,2053,..."
    fi
done
PORT_LIST=$(echo $FREE)
[ -n "$PORT_LIST" ] || die "все выбранные UDP-порты заняты — укажите свободные: --ports 8443,2053,..."
FIRST_PORT=${PORT_LIST%% *}
PORTS_CSV=$(echo "$PORT_LIST" | tr ' ' ',')
say "UDP-порты: $PORT_LIST (основной $FIRST_PORT)"

# TCP/443 нужен только своему сертификату: проверка Let's Encrypt приходит
# по TCP. Если там уже чужой веб-сервер — это не беда, а даже удобно: он
# станет сайтом-прикрытием. Но тогда сертификат нужен готовый. Наш же
# прежний сервер на TCP/443 (обновление) помехой не считается.
tcp_owner() {
    command -v ss >/dev/null 2>&1 || return 0
    ss -lntpH "( sport = :$1 )" 2>/dev/null | sed -n 's/.*users:((\("[^"]*"\).*/\1/p' | tr -d '"' | head -1
}
tcp_443=$(tcp_owner 443)
if [ -n "$tcp_443" ] && [ "$tcp_443" != "vpnserver" ]; then
    if [ "$OWN_CERT" = "no" ]; then
        echo "TCP/443 занят:" >&2
        ss -lntp 2>/dev/null | grep -E "[:.]443 " >&2 || true
        die "там уже чужой веб-сервер ($tcp_443), и проверку Let's Encrypt провести нечем.
     Два выхода:
       1) оставить его и дать masquevpn готовый сертификат (тот же, что у него):
            $self $DOMAIN --cert /etc/letsencrypt/live/$DOMAIN/fullchain.pem \\
                  --key  /etc/letsencrypt/live/$DOMAIN/privkey.pem
          masquevpn возьмёт только UDP, TCP останется за ним;
       2) освободить TCP/443 и ставить с выдачей сертификата."
    fi
    say "TCP/443 занят чужим веб-сервером ($tcp_443) — беру только UDP, сертификат из файлов"
    TCP_BUSY=yes
else
    TCP_BUSY=no
    [ "$OWN_CERT" = "no" ] && say "TCP/443 свободен — возьму его для сертификата и обычного HTTPS"
fi

# ---------- SOCKS5 ----------
SOCKS_DIR=/etc/masquevpn/socks
EXISTING_SOCKS="$SOCKS_DIR"
if [ ! -e /etc/masquevpn ] && [ -d /etc/govpn/socks ]; then
    EXISTING_SOCKS=/etc/govpn/socks
fi
if [ -f "$EXISTING_SOCKS/server.json" ]; then
    saved_port=$("$here/$BIN" socks port -dir "$EXISTING_SOCKS") || die "не удалось прочитать порт SOCKS5"
    [ -z "$SOCKS_PORT" ] || [ "$SOCKS_PORT" = "$saved_port" ] ||
        die "существующий SOCKS5 использует TCP/$saved_port"
    SOCKS_PORT="$saved_port"
fi
SOCKS_PORT=${SOCKS_PORT:-1080}
case "$SOCKS_PORT" in 0*|*[!0-9]*) die "--socks-port: нужен номер от 1 до 65535" ;; esac
[ "$SOCKS_PORT" -le 65535 ] || die "--socks-port: нужен номер от 1 до 65535"
[ "$SOCKS_PORT" != 443 ] || die "TCP/443 зарезервирован для HTTPS"
socks_owner=$(tcp_owner "$SOCKS_PORT")
if [ -n "$socks_owner" ] && { [ "$socks_owner" != vpnserver ] || [ ! -f "$EXISTING_SOCKS/server.json" ]; }; then
    die "TCP/$SOCKS_PORT занят ($socks_owner). Укажите свободный --socks-port"
fi

if [ "$EGRESS" = keep ] && [ "${MASQUEVPN_YES:-${GOVPN_YES:-}}" != 1 ] && [ -t 0 ]; then
    printf "Использовать SOCKS5 другого MasqueVPN-сервера для выхода в интернет? [y/N] "
    read -r answer
    case "$answer" in
        y|Y|yes|да) EGRESS=proxy ;;
    esac
fi
if [ "$EGRESS" = proxy ]; then
    socks_stage=$(mktemp -d)
    trap 'rm -rf "$socks_stage"' EXIT
    if [ -n "$UPSTREAM_FILE" ]; then
        "$here/$BIN" socks import -dir "$socks_stage" -file "$UPSTREAM_FILE" ||
            die "не удалось прочитать конфиг выходного SOCKS5"
    else
        printf "Вставьте строку из client.json второго сервера (ввод скрыт): "
        (
            tty_settings=$(stty -g)
            trap 'stty "$tty_settings"' EXIT
            trap 'exit 1' HUP INT TERM
            stty -echo
            IFS= read -r profile
            printf '%s\n' "$profile"
        ) > "$socks_stage/pasted"
        printf '\n'
        "$here/$BIN" socks import -dir "$socks_stage" -file "$socks_stage/pasted" ||
            die "не удалось прочитать конфиг выходного SOCKS5"
    fi
    "$here/$BIN" socks import -dir "$EXISTING_SOCKS" -file "$socks_stage/upstream.json" -vpn-config "$EXISTING_CFG" -check ||
        die "некорректный конфиг выходного SOCKS5"
fi
if [ "$EGRESS" = proxy ] || { [ "$EGRESS" = keep ] && [ -f "$EXISTING_SOCKS/upstream.json" ]; }; then
    EGRESS_LINE="через второй сервер по SOCKS5"
else
    EGRESS_LINE="напрямую"
fi

# ---------- A-запись ----------
# Если домен не указывает сюда, Let's Encrypt откажет, а лимит на неудачные
# проверки потратится. Лучше остановиться здесь.
myip=""
for u in https://api.ipify.org https://ifconfig.me/ip; do
    myip=$(curl -fsS --max-time 10 "$u" 2>/dev/null) && break
done
if [ -n "$myip" ]; then
    resolved=""
    if command -v getent >/dev/null 2>&1; then
        resolved=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1; exit}')
    fi
    if [ -z "$resolved" ]; then
        echo "ПРЕДУПРЕЖДЕНИЕ: не удалось разрешить $DOMAIN — проверьте A-запись сами" >&2
    elif [ "$resolved" != "$myip" ]; then
        if [ "$OWN_CERT" = "yes" ]; then
            echo "ПРЕДУПРЕЖДЕНИЕ: A-запись $DOMAIN ведёт на $resolved, а этот сервер — $myip." >&2
            echo "     Сертификат уже есть, так что установка пройдёт, но клиент сюда не попадёт." >&2
        else
            die "A-запись $DOMAIN ведёт на $resolved, а этот сервер — $myip.
     Пока они не совпадут, Let's Encrypt сертификат не выдаст."
        fi
    else
        say "A-запись $DOMAIN → $myip, совпадает"
    fi
else
    echo "ПРЕДУПРЕЖДЕНИЕ: не удалось узнать внешний адрес — A-запись не проверена" >&2
fi

# ---------- сайт-прикрытие ----------
# Тонкость, которую легко пропустить. Снаружи домен один, а отвечают на него
# двое: чужой веб-сервер по TCP и masquevpn по UDP (HTTP/3). Если masquevpn покажет
# свой встроенный сайт, у одного домена окажется два разных содержимого —
# по TCP одно, по QUIC другое. Для того, кто ищет туннели, это готовый
# признак. Поэтому в этом режиме masquevpn должен показывать тот же сайт, а взять
# его можно только с локального порта: тот, что на 443, занят TLS соседа.
if [ "$OWN_CERT" = "yes" ] && [ -z "$COVER" ]; then
    if ss -lnt 2>/dev/null | grep -qE "127\.0\.0\.1:8080 "; then
        COVER="http://127.0.0.1:8080"
        say "нашёл сайт на 127.0.0.1:8080 — он и будет прикрытием"
    else
        cat >&2 <<EOF

ПРЕДУПРЕЖДЕНИЕ: сайт-прикрытия нет, будет показан встроенный.

     По TCP ваш домен отдаёт сайт соседнего веб-сервера, а по HTTP/3 отдаст
     наш встроенный — разное содержимое на одном домене заметно.
     Чтобы этого не было, добавьте соседу локальный порт с тем же сайтом
     (443 при этом не трогается):

         server {
             listen 127.0.0.1:8080;
             server_name $DOMAIN;
             ... тот же root/proxy_pass, что и в блоке на 443 ...
         }

     и переустановите с ключом  --cover http://127.0.0.1:8080
EOF
    fi
fi

# ---------- что будет сделано ----------
# До этого места скрипт только смотрел. Дальше он меняет систему, поэтому
# сначала показывает, что именно, — на чужом сервере иначе нельзя.
UDP_WORDS=$(echo "$PORT_LIST" | sed 's#\([0-9][0-9]*\)#\1/udp#g')
if [ "$OWN_CERT" = "yes" ]; then
    PORTS="$UDP_WORDS; TCP остаётся за соседом"
    CERT_WHERE="$CERT
                  (обновление подхватывается без перезапуска)"
    ACME_LINE=""
else
    PORTS="$UDP_WORDS и 443/tcp"
    CERT_WHERE="Let's Encrypt, режим ${MODE#--}"
    ACME_LINE="  /var/lib/masquevpn/acme/                  ключ аккаунта и сертификаты
"
fi
# Файрвол на самой машине: если включён ufw или firewalld, порты надо
# открыть, иначе запасные порты есть только на бумаге.
FIREWALL=""
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    FIREWALL=ufw
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    FIREWALL=firewalld
fi
if [ -n "$FIREWALL" ]; then
    FIREWALL_LINE="  Файрвол ($FIREWALL): будут открыты $UDP_WORDS
"
else
    FIREWALL_LINE=""
fi
if [ -n "$COVER" ]; then
    COVER_LINE="  Сайт-прикрытие: $COVER"
else
    COVER_LINE="  Сайт-прикрытие: встроенный"
fi
cat <<EOF

Проверки пройдены. Будет сделано:

  /usr/local/bin/vpnserver              бинарник сервера
  /etc/masquevpn/server.json                конфигурация (домен $DOMAIN, порты $PORT_LIST)
  /etc/masquevpn/clients.json               реестр клиентов, первый клиент
$ACME_LINE  /etc/systemd/system/masquevpn.service     служба, запуск при загрузке
  $SOCKS_DIR/client.json       конфиг доступа к SOCKS5 (TCP/$SOCKS_PORT)
  Выход VPN и SOCKS5: $EGRESS_LINE

  Порты:          $PORTS
  Сертификат:     $CERT_WHERE
$COVER_LINE

  Сервер создаёт таблицы nftables для NAT (masquevpn) и фильтра TUN
  (masquevpn_ingress).  Отменить всё: sudo sh $here/uninstall.sh
$FIREWALL_LINE
EOF
if [ "${MASQUEVPN_YES:-${GOVPN_YES:-}}" != "1" ]; then
    printf "Продолжить? [y/N] "
    read -r answer
    case "$answer" in
        y|Y|yes|да) ;;
        *) echo "отменено"; exit 1 ;;
    esac
fi

# ---------- переезд с прежнего имени ----------
# До переименования проекта сервер жил в /etc/govpn и /var/lib/govpn со
# службой govpn.service. Переносим всё на новое место один раз, сохранив
# копию: в /etc/govpn лежит реестр со всеми ключами, и потерять его —
# отключить всех клиентов разом.
if [ -d /etc/govpn ] && [ ! -L /etc/govpn ] && [ ! -e /etc/masquevpn ]; then
    say "найдена установка под прежним именем (govpn) — переношу на masquevpn"
    ts=$(date +%s)
    backup="/root/govpn-backup-$ts.tar.gz"
    dirs="/etc/govpn"
    if [ -d /var/lib/govpn ]; then dirs="$dirs /var/lib/govpn"; fi
    # shellcheck disable=SC2086
    (umask 077 && tar -czf "$backup" $dirs)
    say "  копия прежних данных: $backup (там ключи всех клиентов)"
    systemctl stop govpn 2>/dev/null || true
    systemctl disable govpn >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/govpn.service
    mv /etc/govpn /etc/masquevpn
    if [ -d /var/lib/govpn ] && [ ! -e /var/lib/masquevpn ]; then
        mv /var/lib/govpn /var/lib/masquevpn
    fi
    # Пути внутри конфигурации — на новое место; копия рядом.
    cp -p /etc/masquevpn/server.json "/etc/masquevpn/server.json.bak.$ts"
    sed -i 's#/etc/govpn/#/etc/masquevpn/#g; s#/var/lib/govpn/#/var/lib/masquevpn/#g' \
        /etc/masquevpn/server.json
    # Старые команды из заметок и инструкций продолжают работать.
    ln -s /etc/masquevpn /etc/govpn
    systemctl daemon-reload
    say "  перенесено; имя туннельного интерфейса в конфигурации оставлено прежним"
fi

# ---------- установка ----------

say "ставлю бинарник в /usr/local/bin/vpnserver"
install -m 0755 "$here/$BIN" /usr/local/bin/vpnserver
mkdir -p /etc/masquevpn /var/lib/masquevpn
chmod 0700 /etc/masquevpn /var/lib/masquevpn
/usr/local/bin/vpnserver socks init -dir "$SOCKS_DIR" -listen ":$SOCKS_PORT" -address "$DOMAIN:$SOCKS_PORT" ||
    die "не удалось подготовить SOCKS5"
case "$EGRESS" in
    proxy) /usr/local/bin/vpnserver socks import -dir "$SOCKS_DIR" -file "$socks_stage/upstream.json" ||
        die "не удалось сохранить конфиг выходного SOCKS5" ;;
    direct) rm -f "$SOCKS_DIR/upstream.json" ;;
esac
if [ "$OWN_CERT" = "no" ]; then
    mkdir -p /var/lib/masquevpn/acme && chmod 0700 /var/lib/masquevpn/acme
fi

# Часть конфигурации, которой режимы и отличаются: откуда сертификат и
# занимать ли TCP.
if [ "$OWN_CERT" = "yes" ]; then
    CERT_BLOCK="  \"cert_file\": \"$CERT\",
  \"key_file\": \"$KEY\","
    # TCP отдан соседу. Он же показывает сайт, отвечает на проверки
    # Let's Encrypt и обновляет тот самый сертификат, который мы читаем.
    TCP_BLOCK='  "tcp": { "disabled": true },'
else
    CERT_BLOCK=""
    TCP_BLOCK='  "tcp": { "listen": ":443" },'
fi
if [ -n "$COVER" ]; then
    COVER_BLOCK="  \"fallback_proxy\": \"$COVER\","
else
    COVER_BLOCK=""
fi

DIRECTORY=""
if [ "$OWN_CERT" = "yes" ]; then
    ACME_BLOCK=""
    say "сертификат из файлов: $CERT"
    say "обновление подхватывается без перезапуска — certbot можно не трогать"
elif [ "$MODE" != "--production" ]; then
    DIRECTORY='
  "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",'
    say "режим STAGING: сертификат будет невалидным, зато лимиты мягкие"
else
    say "режим PRODUCTION: настоящий Let's Encrypt"
fi
if [ "$OWN_CERT" = "no" ]; then
    ACME_BLOCK="  \"acme\": {
    \"domains\": [\"$DOMAIN\"],
    \"email\": \"$EMAIL\",$DIRECTORY
    \"cache_dir\": \"/var/lib/masquevpn/acme\"
  },"
fi

if [ -f /etc/masquevpn/server.json ]; then
    say "конфигурация уже есть, не трогаю: /etc/masquevpn/server.json"
    if [ "$PORT_MODE" != "keep" ]; then
        # Порты — единственное, что правится в готовой конфигурации: их и
        # просили. Правит сам сервер (разбором JSON, с проверкой и копией).
        /usr/local/bin/vpnserver ports -config /etc/masquevpn/server.json -set "$PORTS_CSV" ||
            die "не удалось записать порты в /etc/masquevpn/server.json"
    fi
else
    say "пишу /etc/masquevpn/server.json"
    ALT=$(echo "$PORT_LIST" | cut -s -d' ' -f2- | sed 's/ /, /g')
    if [ -n "$ALT" ]; then
        ALT_BLOCK="
  \"alt_ports\": [$ALT],"
    else
        ALT_BLOCK=""
    fi
    cat > /etc/masquevpn/server.json <<EOF
{
  "listen": ":$FIRST_PORT",$ALT_BLOCK
$ACME_BLOCK$CERT_BLOCK

  "clients_file": "/etc/masquevpn/clients.json",

  "tun": { "name": "masquevpn0", "mtu": 1280 },
  "pool4": "10.66.0.0/24",

  "nat": { "out_interface": "" },
  "shaping": "cloud-gaming-down",
  "packing": { "window": "300us" },
  "server_profile": "stock",

  "fallback_site": {
    "contact": "hello@$DOMAIN"
  },
$COVER_BLOCK
$TCP_BLOCK

  "limits": {
    "max_sessions": 256,
    "max_sessions_per_ip": 8,
    "idle_timeout": "10m"
  },
  "log_level": "info"
}
EOF
    chmod 0600 /etc/masquevpn/server.json
fi

# ---------- профиль транспортных параметров ----------
# Легенда «Caddy»: транспортные параметры quic-go, согласованные с ServerHello,
# который на сервере выдаёт stdlib crypto/tls (тот же стек, что у Caddy). В
# прежних конфигурациях стоит "cdn" (эвристика, выдуманные числа) или
# "cloudflare" (снятый с www.cloudflare.com, но рассогласован с нашим crypto/tls
# ServerHello — см. claude/serverhello.md). Без этой замены переустановка кода
# профиль бы не тронула: старый конфиг мы не перезаписываем.
if grep -qE '"server_profile"[[:space:]]*:[[:space:]]*"(cdn|cloudflare)"' /etc/masquevpn/server.json 2>/dev/null; then
    cp -p /etc/masquevpn/server.json "/etc/masquevpn/server.json.bak.$(date +%s)"
    sed -i -E 's/"server_profile"[[:space:]]*:[[:space:]]*"(cdn|cloudflare)"/"server_profile": "stock"/' \
        /etc/masquevpn/server.json
    say "профиль сервера: переключён на stock (легенда Caddy, согласована с ServerHello)"
    say "  (копия прежней конфигурации — /etc/masquevpn/server.json.bak.*)"
fi

# ---------- сайт-прикрытие: прежнее общее название ----------
# До 28.09.2026 сюда вписывалось «Nimbus Lab» — одно название у всех
# установок, которое находится поиском. Новый сервер его и так не
# показывает (название берётся из домена, остальное — из секретного
# /var/lib/masquevpn/site-seed, который он создаёт сам), а строки из
# конфигурации убираем, чтобы они не вводили в заблуждение.
if grep -q '"title"[[:space:]]*:[[:space:]]*"Nimbus Lab"' /etc/masquevpn/server.json 2>/dev/null; then
    tmp=/etc/masquevpn/server.json.new
    sed '/"title"[[:space:]]*:[[:space:]]*"Nimbus Lab",\{0,1\}[[:space:]]*$/d;
         /"description"[[:space:]]*:[[:space:]]*"Realtime delivery for applications that cannot wait\.",\{0,1\}[[:space:]]*$/d' \
        /etc/masquevpn/server.json > "$tmp"
    chmod 0600 "$tmp"
    # Правка построчная; если из-за нестандартной разметки JSON сломался —
    # оставляем как было: сервер эти строки и так не показывает.
    if /usr/local/bin/vpnserver -config "$tmp" -check >/dev/null 2>&1; then
        cp -p /etc/masquevpn/server.json "/etc/masquevpn/server.json.bak.$(date +%s)"
        mv "$tmp" /etc/masquevpn/server.json
        say "сайт-прикрытие: общее для всех установок название «Nimbus Lab» убрано из конфигурации"
    else
        rm -f "$tmp"
        say "сайт-прикрытие: «Nimbus Lab» в конфигурации оставлен (сервер его всё равно не показывает)"
    fi
fi

/usr/local/bin/vpnserver -config /etc/masquevpn/server.json -check \
    || die "конфигурация не прошла проверку"

# ---------- первый клиент ----------
if [ -f /etc/masquevpn/clients.json ]; then
    say "реестр клиентов уже есть, нового не завожу"
else
    say "завожу первого клиента"
    # Ключ и ссылка — только в файлы (0600), не в терминал: вывод терминала
    # оседает в истории, журналах панелей хостинга и записях сессий.
    # -config, а не -file: из конфигурации берутся запасные порты, и
    # ссылка первого клиента сразу знает их все.
    /usr/local/bin/vpnserver clients add -config /etc/masquevpn/server.json \
        -name "first" -server "$DOMAIN:$FIRST_PORT" -out /etc/masquevpn/client-first.json
    chmod 0600 /etc/masquevpn/clients.json
fi

# ---------- файрвол ----------
/usr/local/bin/vpnserver -config /etc/masquevpn/server.json -socks-dir "$SOCKS_DIR" -check ||
    die "проверка конфигурации сервера не прошла"
case "$FIREWALL" in
    ufw)
        for p in $PORT_LIST; do ufw allow "$p/udp" >/dev/null; done
        ufw allow "$SOCKS_PORT/tcp" >/dev/null
        say "ufw: открыты $UDP_WORDS и $SOCKS_PORT/tcp"
        ;;
    firewalld)
        for p in $PORT_LIST; do firewall-cmd --permanent --add-port="$p/udp" >/dev/null; done
        firewall-cmd --permanent --add-port="$SOCKS_PORT/tcp" >/dev/null
        firewall-cmd --reload >/dev/null
        say "firewalld: открыты $UDP_WORDS и $SOCKS_PORT/tcp"
        ;;
esac

# ---------- служба ----------
say "ставлю службу systemd"
cat > /etc/systemd/system/masquevpn.service <<'EOF'
[Unit]
Description=masquevpn server (MASQUE CONNECT-IP)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vpnserver -config /etc/masquevpn/server.json -socks-dir /etc/masquevpn/socks
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable masquevpn >/dev/null 2>&1 || true
systemctl restart masquevpn

# ---------- ждём сертификат ----------
if [ "$OWN_CERT" = "yes" ]; then
    say "проверяю, что служба держится (15 секунд)"
    sleep 5
    systemctl is-active --quiet masquevpn || {
        echo "--- журнал ---" >&2
        journalctl -u masquevpn --since "-2 min" --no-pager >&2 || true
        die "служба остановилась"
    }
    sleep 10
    systemctl is-active --quiet masquevpn || {
        echo "--- журнал ---" >&2
        journalctl -u masquevpn --since "-2 min" --no-pager >&2 || true
        die "служба остановилась не сразу — смотрите журнал выше"
    }
    say "служба работает"
    i=90
else
say "жду, пока сервер поднимется и возьмёт сертификат (до 90 секунд)"
i=0
fi
while [ $i -lt 90 ]; do
    if journalctl -u masquevpn --since "-2 min" 2>/dev/null | grep -q "сертификат получен"; then
        say "сертификат получен"
        break
    fi
    if ! systemctl is-active --quiet masquevpn; then
        echo "--- журнал ---" >&2
        journalctl -u masquevpn --since "-2 min" --no-pager >&2 || true
        die "служба остановилась"
    fi
    i=$((i + 3))
    sleep 3
done

echo
say "готово. Что дальше:"
echo "   журнал:        journalctl -u masquevpn -f"
echo "   клиенты:       vpnserver clients list -config /etc/masquevpn/server.json"
echo "   новый клиент:  vpnserver clients add -config /etc/masquevpn/server.json -name ИМЯ -server $DOMAIN:$FIRST_PORT -out /root/ИМЯ.json"
echo "   порты UDP:     $PORT_LIST — откройте их и в файрволе хостинга (панель провайдера), если он есть"
echo "   доступ первого клиента: /etc/masquevpn/client-first.link (ссылка = ключ, не пересылайте открыто)"
echo "   конфиг SOCKS5: $SOCKS_DIR/client.json (содержит пароль)"
echo "   порт SOCKS5:   TCP/$SOCKS_PORT — откройте его в файрволе хостинга для подключающихся серверов"
echo "   выход трафика VPN и SOCKS5: $EGRESS_LINE"
echo "   диагностика:   sudo sh $here/diag.sh"
if [ "$OWN_CERT" = "no" ] && [ "$MODE" != "--production" ]; then
    echo
    echo "   Сейчас STAGING. Убедившись, что всё работает, повторите:"
    echo "     sudo rm /etc/masquevpn/server.json && $self $DOMAIN $EMAIL --production"
fi
