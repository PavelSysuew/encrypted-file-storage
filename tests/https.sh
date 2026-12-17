#!/usr/bin/env bash
set -euo pipefail
server=$1
client=$2
root=$3
work=$(mktemp -d)
pid=
cleanup() {
    local status=$?
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    if (( status != 0 )); then
        for log in "$work"/*.log; do
            if [[ -f $log ]]; then cat "$log" >&2; fi
        done
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
"$root/scripts/create-cert.sh" "$work/tls" >"$work/tls.log" 2>&1
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
url=https://localhost:$port
ca=$work/tls/ca.crt
body=$work/response
start() {
    "$server" "$work/data" "$work/tls/server.crt" "$work/tls/server.key" "$port" 4 "$1" >>"$work/server.log" 2>&1 &
    pid=$!
    for _ in {1..100}; do
        if curl -sS --max-time 1 --cacert "$ca" "$url/api/files" >/dev/null 2>&1; then return; fi
        kill -0 "$pid"
        sleep 0.05
    done
    return 1
}
call() {
    local expected=$1 path=$2 status
    shift 2
    if ! status=$(curl -sS --max-time 12 --cacert "$ca" -o "$body" -w '%{http_code}' "$@" "$url$path"); then
        printf 'Ошибка curl на маршруте %s, ожидался HTTP %s, получен %s\n' "$path" "$expected" "$status" >&2
        return 1
    fi
    if [[ $status != "$expected" ]]; then
        printf 'HTTP %s, ожидался %s, маршрут %s\n' "$status" "$expected" "$path" >&2
        head -c 1000 "$body" >&2
        return 1
    fi
}
field() {
    python3 -c 'import json,sys; v=json.load(sys.stdin); print((v[0] if isinstance(v,list) else v)[sys.argv[1]])' "$1" <"$body"
}
credentials() {
    call "$1" "/api/$2" -H 'Content-Type: application/json' --data "{\"username\":\"$3\",\"password\":\"$4\"}"
}

start 90
credentials 201 register student1 password123
credentials 409 register student1 password123
credentials 201 register student2 password456
credentials 401 login student1 incorrect123
credentials 200 login student1 password123
token=$(field token)
credentials 200 login student2 password456
other=$(field token)
auth=(-H "Authorization: Bearer $token")
other_auth=(-H "Authorization: Bearer $other")
call 401 /api/files
call 401 /api/files -H "Authorization: Bearer $(printf '%064d' 0)"
call 200 /api/files "${auth[@]}"
[[ $(cat "$body") == '[]' ]]
call 400 /api/files "${auth[@]}" -H 'Content-Type: application/octet-stream' -H 'X-Filename-Hex: 61' --data 'bad'
call 400 /api/files/no-valid-id "${auth[@]}"

# Реальный клиент выполняет оба алгоритма с одним и тем же тестовым ключом.
key=00112233445566778899aabbccddeeff
head -c 8193 /dev/urandom >"$work/source.bin"
{
    printf '2\nstudent1\npassword123\n'
    printf '2\n%s\n1\n128\n1\n%s\n' "$work/source.bin" "$key"
    printf '3\n1\n%s\n%s\n' "$work/result.bin" "$key"
    printf '5\n0\n'
} | "$client" localhost "$port" "$ca" 4 >"$work/client.log" 2>&1
cmp "$work/source.bin" "$work/result.bin"
call 200 /api/files "${auth[@]}"
id=$(field id)
[[ $(field size) == 8193 && $(field path) == "/files/$id.enc" ]]
call 200 "/api/files/$id" "${auth[@]}"
cp "$body" "$work/container"
cmp "$work/container" "$work/data/files/$id.enc"
# Изолированная проверка защитной проверки ссылок с двумя тестовыми файлами.
mv -- "$work/data/files/$id.enc" "$work/real.enc"
ln -s -- "$work/container" "$work/data/files/$id.enc"
call 403 "/api/files/$id" "${auth[@]}"
mv -T -- "$work/real.enc" "$work/data/files/$id.enc"
call 404 "/api/files/$id" "${other_auth[@]}"
call 404 "/api/files/$id" "${other_auth[@]}" -X DELETE
call 200 /api/files "${other_auth[@]}"
[[ $(cat "$body") == '[]' ]]
# Валидация имени: в имени метаданных запрещены разделители каталогов.
call 400 /api/files "${auth[@]}" -H 'Content-Type: application/octet-stream' \
    -H 'X-Filename-Hex: 612f62' --data-binary @"$work/container"
call 400 /api/files "${auth[@]}" -H 'Content-Type: application/octet-stream' \
    -H 'X-Filename-Hex: 2e2e' --data-binary @"$work/container"
truncate -s 4194401 "$work/oversized"
# Ожидается отклонение слишком длинного тела до его обработки.
call 413 /api/files "${auth[@]}" -H 'Expect: 100-continue' -H 'Content-Type: application/octet-stream' \
    --data-binary @"$work/oversized"
{
    printf '2\nstudent1\npassword123\n'
    printf '2\n%s\n1\n128\n1\n%s\n0\n' "$work/oversized" "$key"
} | "$client" localhost "$port" "$ca" 8 >"$work/over-limit.log" 2>&1
grep -q 'Превышен размер запроса' "$work/over-limit.log"


# Отдельные TLS-соединения загружают копии одновременно.
requests=()
for index in {1..4}; do
    (
        body=$work/concurrent-$index
        call 201 /api/files "${other_auth[@]}" -H 'Expect: 100-continue' -H 'Content-Type: application/octet-stream' \
            -H 'X-Filename-Hex: 636f7079' --data-binary @"$work/container"
    ) &
    requests+=("$!")
done
for request in "${requests[@]}"; do wait "$request"; done
call 200 /api/files "${other_auth[@]}"
python3 -c 'import json,sys; v=json.load(sys.stdin); assert len(v)==len({x["id"] for x in v})==4' <"$body"

# Разрыв соединения с непереданным телом запроса не публикует файл.
python3 - "$port" "$ca" "$token" <<'PY'
import socket
import ssl
import sys
port, ca, token = sys.argv[1:]
context = ssl.create_default_context(cafile=ca)
with context.wrap_socket(socket.create_connection(('localhost', int(port))), server_hostname='localhost') as conn:
    conn.sendall((
        'POST /api/files HTTP/1.1\r\nHost: localhost\r\n'
        f'Authorization: Bearer {token}\r\n'
        'Content-Type: application/octet-stream\r\n'
        'Content-Length: 8192\r\nX-Filename-Hex: 61\r\n\r\nCSTG'
    ).encode())
PY
call 200 /api/files "${auth[@]}"
python3 -c 'import json,sys; assert len(json.load(sys.stdin))==1' <"$body"

# Ошибка ключа сохраняет существующий файл даже после согласия на перезапись.
{
    printf '2\nstudent1\npassword123\n'
    printf '3\n1\n%s\nда\n%032d\n' "$work/result.bin" 0
    printf '0\n'
} | "$client" localhost "$port" "$ca" 4 >>"$work/client.log" 2>&1
cmp "$work/source.bin" "$work/result.bin"
grep -q 'нарушена целостность' "$work/client.log"

# Проверка доверия и имени средствами клиентского приложения.
printf '2\nstudent1\npassword123\n0\n' |
    "$client" localhost "$port" - 4 >"$work/untrusted.log" 2>&1
grep -q 'проверки TLS' "$work/untrusted.log"
printf '2\nstudent1\npassword123\n0\n' |
    "$client" localhost. "$port" "$ca" 4 >"$work/wrong-name.log" 2>&1
grep -q 'проверки TLS' "$work/wrong-name.log"

{
    printf '2\nstudent1\npassword123\n'
    printf '2\n%s\n2\n128\n1\n%s\n' "$work/source.bin" "$key"
    # Список упорядочен по секундам и ID. Дожидаемся отдельной операции ниже.
    printf '0\n'
} | "$client" localhost "$port" "$ca" 4 >>"$work/client.log" 2>&1
call 200 /api/files "${auth[@]}"
number=$(python3 -c 'import json,sys; v=json.load(sys.stdin); print(next(i for i,x in enumerate(v,1) if x["id"]!=sys.argv[1]))' "$id" <"$body")
{
    printf '2\nstudent1\npassword123\n'
    printf '3\n%s\n%s\n%s\n0\n' "$number" "$work/result-twofish.bin" "$key"
} | "$client" localhost "$port" "$ca" 4 >>"$work/client.log" 2>&1
cmp "$work/source.bin" "$work/result-twofish.bin"

call 204 "/api/files/$id" "${auth[@]}" -X DELETE
call 404 "/api/files/$id" "${auth[@]}"
call 204 /api/logout "${auth[@]}" -X POST
call 401 /api/files "${auth[@]}"

kill "$pid"
wait "$pid"
pid=
orphan=$work/data/files/00000000000000000000000000000001.enc
temporary=$work/data/files/00000000000000000000000000000002.tmp
cp "$work/container" "$orphan"
cp "$work/container" "$temporary"
start 2
[[ ! -e $orphan && ! -e $temporary ]]
# Файлы и прежний токен сохранились при перезапуске.
call 200 /api/files "${other_auth[@]}"
python3 -c 'import json,sys; assert len(json.load(sys.stdin))==4' <"$body"
credentials 200 login student1 password123
expiring=$(field token)
sleep 2.2
call 401 /api/files -H "Authorization: Bearer $expiring"
