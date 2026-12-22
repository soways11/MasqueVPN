#!/bin/sh
# Установка сервера masquevpn.
#
#   sudo sh install.sh --production
#   sudo sh install.sh ДОМЕН ПОЧТА --production
#
#       В терминале недостающие домен и почту скрипт запросит сам.
#       При обновлении почта берётся из действующей конфигурации.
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
#   IPv6 всегда включён. Для выхода в интернет нужен IPv6 на выходном VPS.
#   --upstream-quic ФАЙЛ    VPN-конфиг или ссылка выходного сервера (или "-")
#   --direct-egress         убрать ранее настроенный выход через второй сервер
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
UPSTREAM_FILE=""
EGRESS=keep
DEFAULT_PORTS="443 8443 2053 2083 2087 2096"

while [ $# -gt 0 ]; do
    case "$1" in
        --production) MODE="--production" ;;
        --cover) COVER="${2:-}"; shift ;;
        --ports) PORTS_ARG="${2:-}"; [ -n "$PORTS_ARG" ] || { echo "--ports: нужен список или default" >&2; exit 2; }; shift ;;
        --ipv6) : ;; # совместимость с командами для 1.3.2
        --upstream-quic)
            [ "$EGRESS" = keep ] && [ -n "${2:-}" ] || { echo "--upstream-quic: нужен файл; укажите один режим выхода" >&2; exit 2; }
            UPSTREAM_FILE="$2"; EGRESS=quic; shift ;;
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

[ "$(id -u)" = "0" ] || die "нужен root: $self ..."

PANEL=/usr/local/bin/panel-masquevpn
if [ -e "$PANEL" ] || [ -L "$PANEL" ]; then
    [ "$(readlink "$PANEL" || true)" = /usr/local/bin/vpnserver ] || die "$PANEL уже занят другой программой"
fi

# Режим определяется тем, дали ли готовый сертификат.
if [ -n "$CERT" ] || [ -n "$KEY" ]; then
    OWN_CERT=yes
    [ -n "$CERT" ] && [ -n "$KEY" ] || die "--cert и --key задаются вместе"
    [ -f "$CERT" ] || die "нет файла сертификата: $CERT"
    [ -f "$KEY" ]  || die "нет файла ключа: $KEY"
else
    OWN_CERT=no
fi

# ---------- архитектура ----------
case "$(uname -m)" in
    x86_64|amd64)  BIN=vpnserver-amd64 ;;
    aarch64|arm64) BIN=vpnserver-arm64 ;;
    *) die "архитектура $(uname -m) не поддерживается этим пакетом (есть amd64 и arm64)" ;;
esac
[ -f "$here/$BIN" ] || die "рядом со скриптом нет $BIN"
say "архитектура $(uname -m), беру $BIN"

# Домен и почта попадут в JSON и в команды сервера. Проверяем также
# аргументы командной строки. Канал с профилем --upstream-quic - не читаем.
valid_domain() {
    case "$1" in
        ''|*[!a-zA-Z0-9.-]*|.*|*.|*..*|-*|*-|*.-*|*-.*) return 1 ;;
    esac
    printf '%s\n' "$1" | LC_ALL=C awk -F. '
        NF < 2 || length($0) > 253 || $NF ~ /^[0-9]+$/ { exit 1 }
        { for (i=1; i<=NF; i++) if (length($i)>63) exit 1 }
    '
}

valid_email() {
    case "$1" in
        *@*@*|@*|.*|*.@*|*..*|*[!a-zA-Z0-9._+%@-]*) return 1 ;;
        *@*) ;;
        *) return 1 ;;
    esac
    valid_domain "${1#*@}" || return 1
    case "$(printf '%s' "${1#*@}" | tr '[:upper:]' '[:lower:]')" in
        example.com|example.org|example.net) return 1 ;;
    esac
}

# В сценариях без терминала требуем недостающие аргументы явно.
read_field() {
    if [ -n "$1" ]; then
        "$2" "$1" || die "$4"
        printf '%s\n' "$1"
        return
    fi
    [ -t 0 ] && [ "$UPSTREAM_FILE" != "-" ] || die "$4 Передайте значение в командной строке."
    while :; do
        printf '%s ' "$3" >&2
        IFS= read -r value || die "ввод прерван"
        if "$2" "$value"; then
            printf '%s\n' "$value"
            return
        fi
        printf '%s\n' "$4" >&2
    done
}

DOMAIN=$(read_field "$DOMAIN" valid_domain "Введите домен VPN-сервера:" \
    "Укажите домен без https://, порта и пути. Для международных имён используйте Punycode.")

# ---------- порты ----------
# Портов несколько: основной и запасные. Провайдеры режут UDP по номеру
# порта (у одного из наших клиентов не проходил UDP/443 целиком), и клиент
# в таком случае сам переходит на следующий порт из списка.
EXISTING_CFG=""
for c in /etc/masquevpn/server.json /etc/govpn/server.json; do
    if [ -f "$c" ]; then EXISTING_CFG="$c"; break; fi
done

# При обновлении берём режим TLS из действующей конфигурации.
if [ -n "$EXISTING_CFG" ] && [ "$OWN_CERT" = no ] && "$here/$BIN" panel file-tls "$EXISTING_CFG"; then
    OWN_CERT=yes
fi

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
        if [ "$tcp_443" = nginx ]; then
            echo "Пути из nginx (выберите пару для $DOMAIN):" >&2
            nginx -T 2>/dev/null | grep -E '^[[:space:]]*(server_name|ssl_certificate|ssl_certificate_key)[[:space:]]' >&2 || true
        fi
        die "для своего Let's Encrypt нужен свободный TCP/443. Чтобы оставить веб-сервер и взять только UDP,
     укажите существующие файлы сертификата и ключа домена:
     $self $DOMAIN --cert /путь/fullchain.pem --key /путь/privkey.pem --ports $PORTS_CSV"
    fi
    say "TCP/443 занят чужим веб-сервером ($tcp_443) — беру только UDP, сертификат из файлов"
    TCP_BUSY=yes
else
    TCP_BUSY=no
    [ "$OWN_CERT" = "no" ] && say "TCP/443 свободен — возьму его для сертификата и обычного HTTPS"
fi

# Только при создании конфигурации ACME. На обновлении server.json
# уже содержит настройки сертификата, новая почта туда не записывается.
if [ "$OWN_CERT" = no ] && [ -z "$EXISTING_CFG" ]; then
    EMAIL=$(read_field "$EMAIL" valid_email "Введите почту для Let's Encrypt:" \
        "Укажите действующий адрес почты для Let's Encrypt. Адреса на example.com, example.org и example.net не подходят.")
fi

# ---------- QUIC-выход ----------
RELAY_FILE=/etc/masquevpn/relay.json
MIGRATION_FILE=/etc/masquevpn/.relay-migrated
OLD_DIR=/etc/masquevpn
if [ ! -e /etc/masquevpn ] && [ -d /etc/govpn ]; then
    OLD_DIR=/etc/govpn
fi
OLD_RELAY="$OLD_DIR/relay.json"
OLD_PROXY="$OLD_DIR/socks/upstream.json"
MIGRATE_PROXY=no
if [ -f "$OLD_PROXY" ] && [ ! -f "$OLD_DIR/.relay-migrated" ]; then
    MIGRATE_PROXY=yes
fi

if [ "$EGRESS" = keep ] && [ "${MASQUEVPN_YES:-${GOVPN_YES:-}}" != 1 ] && [ -t 0 ]; then
    printf "Настроить выход через второй MasqueVPN-сервер по QUIC? [y/N] "
    read -r answer
    case "$answer" in y|Y|yes|да) EGRESS=quic ;; esac
fi

if [ "$EGRESS" = keep ] && [ ! -f "$OLD_RELAY" ] && [ "$MIGRATE_PROXY" = yes ]; then
    # Автоматически переносим только VPN-профиль. Старый SOCKS5-профиль
    # не должен молча переключать клиентов на прямой выход.
    if ! "$here/$BIN" relay import -file "$OLD_PROXY" -local-host "$DOMAIN" -check >/dev/null 2>&1; then
        die "старый профиль выхода нельзя использовать по QUIC. Укажите --upstream-quic ФАЙЛ с VPN-доступом второго сервера или --direct-egress для прямого выхода."
    fi
    EGRESS=quic
    UPSTREAM_FILE="$OLD_PROXY"
fi

if [ "$EGRESS" = quic ]; then
    relay_stage=$(mktemp -d)
    trap 'rm -rf "$relay_stage"' EXIT
    if [ -z "$UPSTREAM_FILE" ]; then
        printf "Вставьте VPN-ссылку masquevpn:// выходного сервера (ввод скрыт): "
        (
            tty_settings=$(stty -g)
            trap 'stty "$tty_settings"' EXIT
            trap 'exit 1' HUP INT TERM
            stty -echo
            IFS= read -r profile
            printf '%s\n' "$profile"
        ) > "$relay_stage/pasted"
        printf '\n'
        UPSTREAM_FILE="$relay_stage/pasted"
    fi
    "$here/$BIN" relay import -file "$UPSTREAM_FILE" -out "$relay_stage/relay.json" -local-host "$DOMAIN" -vpn-config "$EXISTING_CFG" ||
        die "не удалось прочитать конфиг QUIC-выхода"
elif [ "$EGRESS" = keep ] && [ -f "$OLD_RELAY" ]; then
    "$here/$BIN" relay import -file "$OLD_RELAY" -local-host "$DOMAIN" -vpn-config "$EXISTING_CFG" -check ||
        die "существующий конфиг QUIC-выхода не прошёл проверку"
fi
RELAY_ARGS=""
if [ "$EGRESS" = quic ] || { [ "$EGRESS" = keep ] && [ -f "$OLD_RELAY" ]; }; then
    EGRESS_LINE="через второй сервер по MASQUE/QUIC"
    RELAY_ARGS="-upstream-quic $RELAY_FILE"
else
    EGRESS_LINE="напрямую"
fi

# IPv6 обязателен при установке и обновлении. На входе достаточно
# поддержки IPv6 в ядре, так как QUIC до второго VPS может идти по IPv4.
IPV6_RELAY=false
if [ -n "$RELAY_ARGS" ]; then
    IPV6_RELAY=true
    say "для IPv6 через QUIC сначала включите IPv6 на выходном сервере"
fi
"$here/$BIN" ipv6 -config "$EXISTING_CFG" -relay="$IPV6_RELAY" -check ||
    die "проверка IPv6 не прошла"

# ---------- A-запись ----------
# Если домен не указывает сюда, Let's Encrypt откажет, а лимит на неудачные
# проверки потратится. Лучше остановиться здесь.
myip=""
for u in https://api.ipify.org https://ifconfig.me/ip; do
    myip=$(curl -4 -fsS --max-time 10 "$u" 2>/dev/null) && break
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
if [ "$OWN_CERT" = "yes" ] && [ -z "$COVER" ] && [ -z "$EXISTING_CFG" ]; then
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
if [ -n "$EXISTING_CFG" ]; then
    CERT_WHERE="настройки из $EXISTING_CFG сохраняются"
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
  /usr/local/bin/panel-masquevpn         управление сервером и клиентами
  /etc/masquevpn/server.json                конфигурация (домен $DOMAIN, порты $PORT_LIST)
  /etc/masquevpn/clients.json               реестр клиентов, первый клиент
$ACME_LINE  /etc/systemd/system/masquevpn.service     служба, запуск при загрузке
  Выход VPN: $EGRESS_LINE
  IPv6 VPN:  включён, существующие пулы сохраняются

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
if [ ! -L "$PANEL" ]; then ln -s /usr/local/bin/vpnserver "$PANEL"; fi
install -d -m 0755 /usr/local/lib/masquevpn
install -m 0755 "$here/diag.sh" "$here/uninstall.sh" /usr/local/lib/masquevpn/
mkdir -p /etc/masquevpn /var/lib/masquevpn
chmod 0700 /etc/masquevpn /var/lib/masquevpn
case "$EGRESS" in
    quic) /usr/local/bin/vpnserver relay import -file "$relay_stage/relay.json" -out "$RELAY_FILE" ||
        die "не удалось сохранить конфиг QUIC-выхода" ;;
    direct) rm -f "$RELAY_FILE" ;;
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
if [ -n "$EXISTING_CFG" ]; then
    say "сохраняю текущие настройки сертификата"
elif [ "$OWN_CERT" = "yes" ]; then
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
if [ -z "$EXISTING_CFG" ] && [ "$OWN_CERT" = "no" ]; then
    ACME_BLOCK="  \"acme\": {
    \"domains\": [\"$DOMAIN\"],
    \"email\": \"$EMAIL\",$DIRECTORY
    \"cache_dir\": \"/var/lib/masquevpn/acme\"
  },"
fi

if [ -f /etc/masquevpn/server.json ]; then
    say "использую существующую конфигурацию: /etc/masquevpn/server.json"
    if [ "$PORT_MODE" != "keep" ]; then
        # Меняем порты только по явному запросу, с проверкой и копией.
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

/usr/local/bin/vpnserver ipv6 -config /etc/masquevpn/server.json -relay="$IPV6_RELAY" -enable ||
    die "не удалось включить IPv6"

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

set --
if [ -f "$RELAY_FILE" ]; then set -- -upstream-quic "$RELAY_FILE"; fi
/usr/local/bin/vpnserver -config /etc/masquevpn/server.json "$@" -check ||
    die "проверка конфигурации сервера не прошла"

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
case "$FIREWALL" in
    ufw)
        for p in $PORT_LIST; do ufw allow "$p/udp" >/dev/null; done
        say "ufw: открыты $UDP_WORDS"
        ;;
    firewalld)
        for p in $PORT_LIST; do firewall-cmd --permanent --add-port="$p/udp" >/dev/null; done
        firewall-cmd --reload >/dev/null
        say "firewalld: открыты $UDP_WORDS"
        ;;
esac

# ---------- служба ----------
say "ставлю службу systemd"
cat > /etc/systemd/system/masquevpn.service <<EOF
[Unit]
Description=masquevpn server (MASQUE CONNECT-IP)
After=network-online.target
Wants=network-online.target

[Service]
RuntimeDirectory=masquevpn
RuntimeDirectoryMode=0700
ExecStart=/usr/local/bin/vpnserver -config /etc/masquevpn/server.json${RELAY_ARGS:+ $RELAY_ARGS}
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/masquevpn-backup.service <<'EOF'
[Unit]
Description=MasqueVPN daily backup
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/local/bin/panel-masquevpn backup
EOF
cat > /etc/systemd/system/masquevpn-backup.timer <<'EOF'
[Unit]
Description=MasqueVPN daily backup
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable masquevpn >/dev/null 2>&1 || true
systemctl restart masquevpn

# ---------- ждём сертификат именно от работающего процесса ----------
say "жду подтверждения TLS от службы (до 90 секунд)"
i=0
while ! "$PANEL" ready >/dev/null; do
    if ! systemctl is-active --quiet masquevpn || [ "$i" -ge 90 ]; then
        journalctl -u masquevpn -n 25 --no-pager >&2 || true
        die "служба не подтвердила готовность TLS. Проверьте DNS, TCP/443 и сертификат через panel-masquevpn → 5."
    fi
    sleep 3
    i=$((i + 3))
done
say "сертификат получен"

if [ "$MIGRATE_PROXY" = yes ]; then
    touch "$MIGRATION_FILE"
fi

echo
say "готово. Что дальше:"
echo "   панель:        sudo panel-masquevpn"
echo "   журнал:        journalctl -u masquevpn -f"
echo "   клиенты:       vpnserver clients list -config /etc/masquevpn/server.json"
echo "   новый клиент:  vpnserver clients add -config /etc/masquevpn/server.json -name ИМЯ -server $DOMAIN:$FIRST_PORT -out /root/ИМЯ.json"
echo "   порты UDP:     $PORT_LIST — откройте их и в файрволе хостинга (панель провайдера), если он есть"
if [ -s /etc/masquevpn/client-first.link ]; then
    echo "   исходная ссылка первого клиента: /etc/masquevpn/client-first.link (содержит ключ)"
fi
echo "   актуальная ссылка клиента: panel-masquevpn → 1 → 4 (выберите клиента по номеру)"
echo "   выход трафика VPN: $EGRESS_LINE"
echo "   диагностика:   sudo sh $here/diag.sh"
if [ -z "$EXISTING_CFG" ] && [ "$OWN_CERT" = "no" ] && [ "$MODE" != "--production" ]; then
    echo
    echo "   Сейчас STAGING. Убедившись, что всё работает, повторите:"
    echo "     sudo mv /etc/masquevpn/server.json /etc/masquevpn/server.json.staging && $self $DOMAIN --production"
fi
