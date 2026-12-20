#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# This file is part of SPFBL.
#
# SPFBL is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# SPFBL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with SPFBL.  If not, see <http://www.gnu.org/licenses/>.
#
# SPFBL client for the MTA (Irondome), in Python.
#
# Substitui o /usr/local/bin/spfbl (spfbl.sh) nos comandos que o cliente
# Irondome usa de fato: query, header, malware, malware2, scan e holding
# (chamados pelas ACLs do Exim), e version, diagnose, monitor e firewall
# (chamados pelo instalador, pelo cron e pelo administrador). As saídas, os
# códigos de saída, os arquivos de estado e o /etc/spfbl/spfbl.conf são os
# mesmos do spfbl.sh 3.19, para o Exim e o administrador não verem diferença.
# Os comandos de administração do servidor SPFBL (block, white, user etc.)
# não foram migrados: se o script antigo estiver em /usr/local/bin/spfbl.sh,
# eles são repassados a ele.
#
# Correção (4.2, 20/12/2026): o "install" não instalava nada quando era
# chamado a partir de um arquivo chamado <destino>.new, que é exatamente o
# que o install_client do spfbl.irondome.sh faz: ele baixa este programa em
# /usr/local/bin/spfbl.new e o executa com "install /usr/local/bin/spfbl",
# e o temporário que o install montava era <destino>.new, o próprio arquivo
# em execução. O shutil.copyfile recusava ("are the same file") e nenhum
# cliente se atualizava, em host nenhum. O temporário agora é um nome único
# do tempfile, no mesmo diretório do destino para o os.rename continuar
# atômico, e é apagado se algo falhar.
#
# Correção (4.1, 18/12/2026): parâmetro com acento (assunto ou remetente
# com bytes fora do ASCII) derrubava o comando no Python 3.4 em locale C,
# e o código de saída 1 do Python era lido pelo Exim como BLOCKED: mensagens
# legítimas foram rejeitadas no mx-br. Agora os bytes seguem como chegaram
# (raw), a impressão não falha (out) e nenhuma falha inesperada sai com
# código de bloqueio (crash_exit).
#
# Novidade (4.0, 18/12/2026, pedido do Leandro): no malware2, quando a
# assinatura é uma vacina SPFBL.Phishing.* e a ACL informa o Queue-ID, este
# programa lê a vacina na base do ClamAV (spfbl.ldb), aplica as
# subassinaturas de link (SL) sobre a mensagem e manda as URLs do golpe no
# mesmo comando: MALWARE2 <tickets> <assinatura> [<url> ...]. O servidor
# submete cada URL à inspeção. Sem o Queue-ID, sem a base ou sem SL, o
# comando sai como antes.
#
# Configuração: os valores abaixo são os padrões; o /etc/spfbl/spfbl.conf
# prevalece e não é tocado nas atualizações deste arquivo. O comando
# "install" grava no spfbl.conf os ajustes feitos à mão no script antigo
# (DEEP_ANALYSIS, por exemplo), para valerem nas atualizações futuras.
#
# Requer Python 3.4 ou mais novo; só a biblioteca padrão.
#
# Projeto SPFBL - Copyright Leandro Carlos Rodrigues - leandro@spfbl.net
# https://github.com/leonamp/SPFBL

import base64
import email
import email.utils
import gzip
import html
import io
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from email import policy

VERSION = "4.2"

# ---------------------------------------------------------------------------
# Padrões (o /etc/spfbl/spfbl.conf prevalece).
# ---------------------------------------------------------------------------
CONFIG = {
    "IP_SERVIDOR": "matrix4.spfbl.net",
    "IP_ADMIN": "::1",
    "PORTA_SERVIDOR": "9877",
    "PORTA_ADMIN": "9875",
    "SECURED": "false",
    "QUERY_TIMEOUT": "55",
    "CONNECT_TIMEOUT": "10",
    "MAX_TIMEOUT": "256",
    "DEEP_ANALYSIS": "true",
    "URL_SERVIDOR": "https://matrix.spfbl.net",
    "SPFBL_KEY": "",
    "IP_VERSION": "",
    # Canal das consultas sem chave: http (pelo URL_SERVIDOR, como o curl do
    # spfbl.sh) ou tcp (direto em IP_SERVIDOR:PORTA_SERVIDOR, como o ncat).
    "QUERY_CHANNEL": "http",
    # Pasta da base do ClamAV com o spfbl.ldb; vazio: procura sozinho.
    "CLAMAV_DB": "",
}
# O que o spfbl.conf aceita, com a mesma validação do spfbl.sh.
CONFIG_RULES = {
    "SPFBL_KEY": r"^spfbl_[A-Za-z0-9_-]+$",
    "URL_SERVIDOR": r"^https://[A-Za-z0-9.-]+(:[0-9]+)?$",
    "QUERY_TIMEOUT": r"^[0-9]+$",
    "MAX_TIMEOUT": r"^[0-9]+$",
    "DEEP_ANALYSIS": r"^(true|false)$",
    "IP_VERSION": r"^[46]?$",
    "IP_SERVIDOR": r"^[A-Za-z0-9.:-]+$",
    "IP_ADMIN": r"^[A-Za-z0-9.:-]+$",
    "PORTA_ADMIN": r"^[0-9]+$",
    "PORTA_SERVIDOR": r"^[0-9]+$",
    "SECURED": r"^(true|false)$",
    "CONNECT_TIMEOUT": r"^[0-9]+$",
    "QUERY_CHANNEL": r"^(http|tcp)$",
    "CLAMAV_DB": r"^/[^\s]*$",
}
SPFBL_CONF = "/etc/spfbl/spfbl.conf"
LEGACY_SCRIPT = "/usr/local/bin/spfbl.sh"
INSTALL_TARGET = "/usr/local/bin/spfbl"

TIMEOUT_FILE = "/tmp/SPFBL_TIMEOUT_COUNT"
INTERFACE_FILE = "/tmp/SPFBL_INTERFACE"
KEY_REFUSED_FILE = "/tmp/SPFBL_KEY_REFUSED"
MONITOR_FILE = "/var/tmp/SPFBL_MONITOR"
HOLDING_FILE = "/var/tmp/SPFBL_HOLDING"

# Monitor do serviço no HetrixTools. A chave só tem leitura e está limitada
# ao status deste monitor, dado já público em status.spfbl.net.
HETRIX_URL = "https://api.hetrixtools.com/v3/uptime-monitors?id=acf42641d16137913fcef0a2b40b4d41"
HETRIX_KEY = "2e8532718d586454d2ee2bafe98a4bc9"

DIAG_CONTACT = "contact@spfbl.net"
QUEUE_ID_RE = re.compile(r"^[0-9a-zA-Z]{6}-([0-9a-zA-Z]{11}-[0-9a-zA-Z]{4}|[0-9a-zA-Z]{6}-[0-9a-zA-Z]{2})$")
# Máximo de URLs mandadas num MALWARE2 (o servidor aceita até 10).
MALWARE_URL_MAX = 10
# Prazo da extração das URLs, em segundos: a ACL do Exim está esperando.
EXTRACT_TIMEOUT = 5
# Mensagem maior que isto não passa pela extração.
EXTRACT_MAX_BYTES = 16 * 1024 * 1024

START = time.time()
LOCAL_HOSTNAME = ""


def load_config():
    """Lê o spfbl.conf (nome=valor, aspas opcionais), validando cada valor."""
    global LOCAL_HOSTNAME
    try:
        with open(SPFBL_CONF, "r", encoding="utf-8", errors="replace") as conf:
            for line in conf:
                if "=" not in line:
                    continue
                name, value = line.rstrip("\n").split("=", 1)
                value = value.rstrip("\r")
                if value.startswith('"'):
                    value = value[1:]
                if value.endswith('"'):
                    value = value[:-1]
                rule = CONFIG_RULES.get(name)
                if rule is not None and re.match(rule, value):
                    CONFIG[name] = value
    except (IOError, OSError):
        pass
    name = ""
    try:
        with open("/proc/sys/kernel/hostname", "r") as stream:
            name = stream.readline().strip()
    except (IOError, OSError):
        if CONFIG["SPFBL_KEY"]:
            try:
                name = socket.gethostname()
            except Exception:
                name = ""
    LOCAL_HOSTNAME = name.lower()


def cfg_int(name):
    try:
        return int(CONFIG[name])
    except ValueError:
        return 0


def raw(text):
    """Os bytes de um texto para enviar ou imprimir (18/12). Os parâmetros
    chegam do Exim como bytes; quando o Python não consegue decodificá-los
    (acento fora do UTF-8, ou o Python 3.4 em locale C, que só aceita
    ASCII), ele guarda cada byte estranho como um substituto. Aqui os
    substitutos voltam a ser os bytes originais, como o script antigo
    enviava, em vez de estourar um UnicodeEncodeError."""
    return text.encode("utf-8", "surrogateescape")


def out(text=""):
    """Imprime uma linha sem nunca falhar por causa da codificação: um
    assunto com acento não pode derrubar o comando (18/12)."""
    data = text + "\n"
    try:
        sys.stdout.write(data)
        sys.stdout.flush()
    except UnicodeError:
        try:
            sys.stdout.flush()
            sys.stdout.buffer.write(raw(data))
            sys.stdout.buffer.flush()
        except Exception:
            sys.stdout.write(data.encode("ascii", "replace").decode("ascii"))
            sys.stdout.flush()


def banner():
    out("SPFBL v%s - by Leandro Rodrigues - leandro@spfbl.net" % VERSION)


def read_first(path):
    """O conteúdo de um arquivo de estado, sem a quebra final; '' se não der."""
    try:
        with open(path, "r") as stream:
            return stream.read().strip("\n")
    except (IOError, OSError):
        return ""


def write_state(path, value, mode=None):
    """Grava no mesmo arquivo, sem mv: o /tmp tem sticky bit e o arquivo pode
    ser de outro usuário (exim, root)."""
    try:
        if mode is not None and not os.path.isfile(path):
            open(path, "a").close()
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        with open(path, "w") as stream:
            stream.write(value + "\n")
    except (IOError, OSError):
        pass


# ---------------------------------------------------------------------------
# HTTP sem dependência (no lugar do curl).
# ---------------------------------------------------------------------------
class HttpResult(object):
    """code: o código HTTP como texto ('000' sem resposta); rc: o código de
    saída equivalente do curl; connect: segundos até conectar."""

    def __init__(self, code="000", body="", headers=None, rc=0, connect=0.0):
        self.code = code
        self.body = body
        self.headers = headers or {}
        self.rc = rc
        self.connect = connect


def proxy_in_use():
    for name in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        if os.environ.get(name):
            return True
    return False


def http_request(method, url, body=None, headers=None, connect_timeout=10, max_time=55,
                 ip_version="", interface="", resolve_ip=""):
    """Uma requisição HTTP(S). Nunca levanta exceção: sem resposta, code é
    '000' e rc traz o motivo no código do curl (6 nome, 7 conexão, 28 prazo,
    35 TLS, 60 certificado, 52 sem resposta).

    ip_version: '4' ou '6' força a família; interface: IP de saída;
    resolve_ip: conecta neste IP sem DNS (como o --resolve do curl).
    """
    import http.client
    headers = dict(headers or {})
    deadline = time.time() + max_time
    match = re.match(r"^(https?)://(\[[0-9A-Fa-f:.]+\]|[^/:]+)(?::([0-9]+))?(/.*)?$", url)
    if not match:
        return HttpResult(rc=3)
    scheme, host, port, path = match.group(1), match.group(2), match.group(3), match.group(4) or "/"
    host = host.strip("[]")
    port = int(port) if port else (443 if scheme == "https" else 80)
    if proxy_in_use() and not resolve_ip:
        return http_request_proxy(method, url, body, headers, max_time)
    family = {"4": socket.AF_INET, "6": socket.AF_INET6}.get(ip_version, socket.AF_UNSPEC)
    sock = None
    started = time.time()
    try:
        target = resolve_ip or host
        try:
            infos = socket.getaddrinfo(target, port, family, socket.SOCK_STREAM)
        except socket.gaierror:
            return HttpResult(rc=6)
        last = None
        for info in infos:
            remaining = min(connect_timeout, deadline - time.time())
            if remaining <= 0:
                return HttpResult(rc=28)
            candidate = socket.socket(info[0], info[1], info[2])
            candidate.settimeout(remaining)
            try:
                if interface:
                    candidate.bind((interface, 0))
                candidate.connect(info[4])
                sock = candidate
                break
            except (socket.timeout, OSError) as ex:
                last = ex
                candidate.close()
        if sock is None:
            return HttpResult(rc=28 if isinstance(last, socket.timeout) else 7)
        connect = time.time() - started
        sock.settimeout(max(1.0, deadline - time.time()))
        if scheme == "https":
            context = ssl.create_default_context()
            try:
                sock = context.wrap_socket(sock, server_hostname=host)
            except ssl.SSLError as ex:
                text = str(ex)
                sock.close()
                return HttpResult(rc=60 if "CERTIFICATE_VERIFY_FAILED" in text else 35, connect=connect)
            except ssl.CertificateError:
                sock.close()
                return HttpResult(rc=60, connect=connect)
            except socket.timeout:
                sock.close()
                return HttpResult(rc=28, connect=connect)
            connect = time.time() - started
        connection = http.client.HTTPConnection(host, port)
        connection.sock = sock
        if body is not None and "Content-Type" not in headers:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        headers.setdefault("User-Agent", "spfbl.py/" + VERSION)
        headers.setdefault("Accept", "*/*")
        default_port = 443 if scheme == "https" else 80
        name = ("[%s]" % host) if ":" in host else host
        headers.setdefault("Host", name if port == default_port else "%s:%d" % (name, port))
        connection.request(method, path, body=body, headers=headers)
        sock.settimeout(max(1.0, deadline - time.time()))
        response = connection.getresponse()
        data = response.read()
        result = HttpResult("%03d" % response.status, data.decode("utf-8", "replace"),
                            dict((k.lower(), v) for k, v in response.getheaders()), 0, connect)
        connection.close()
        return result
    except socket.timeout:
        return HttpResult(rc=28)
    except ssl.SSLError:
        return HttpResult(rc=35)
    except Exception:
        return HttpResult(rc=52)
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


def http_request_proxy(method, url, body, headers, max_time):
    """Com proxy no ambiente (https_proxy), como o curl: pela urllib, que
    segue o proxy; sem escolha de família nem de IP de saída."""
    import urllib.error
    import urllib.request
    try:
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        if body is not None and not request.has_header("Content-type"):
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            response = urllib.request.urlopen(request, timeout=max_time)
            code, data, got = response.getcode(), response.read(), response.headers
        except urllib.error.HTTPError as ex:
            code, data, got = ex.code, ex.read(), ex.headers
        return HttpResult("%03d" % code, data.decode("utf-8", "replace"),
                          dict((k.lower(), v) for k, v in got.items()), 0, 0.0)
    except socket.timeout:
        return HttpResult(rc=28)
    except Exception as ex:
        text = str(ex)
        if "CERTIFICATE_VERIFY_FAILED" in text:
            return HttpResult(rc=60)
        if "timed out" in text:
            return HttpResult(rc=28)
        return HttpResult(rc=7)


def version_header():
    return {"X-SPFBL-Version": VERSION}


# ---------------------------------------------------------------------------
# Estado do serviço: contador de timeouts e manutenção programada.
# ---------------------------------------------------------------------------
def hetrix_status(connect_timeout, max_time):
    result = http_request("GET", HETRIX_URL, None, {"Authorization": "Bearer " + HETRIX_KEY},
                          connect_timeout, max_time)
    if result.code[:1] != "2":
        return ""
    return result.body


def is_maintenance():
    """O monitor está em janela de manutenção? Tempo curto: a consulta
    acontece dentro da transação SMTP. Sem resposta, não é manutenção."""
    status = hetrix_status(2, 3)
    return re.search(r'"monitor_status"\s*:\s*"maint"', status) is not None


def increment_timeout():
    count = read_first(TIMEOUT_FILE)
    if count == "" or re.match(r"^[0-9]+$", count):
        count = str(int(count or "0") + 1)
        write_state(TIMEOUT_FILE, count)
    return count


def reset_timeout():
    write_state(TIMEOUT_FILE, "0")


def empty_response():
    """Resposta vazia do servidor. Uma conexão recusada ou um erro HTTP
    volta em menos de 2 segundos (OUT OF SERVICE); um timeout leva pelo
    menos o tempo da conexão (TIMEOUT, até MAX_TIMEOUT seguidos)."""
    elapsed = int(time.time() - START)
    state = read_first(TIMEOUT_FILE)
    if state == "MAINTENANCE":
        return "MAINTENANCE"
    elif (state or "0") == "0" and is_maintenance():
        # Primeira falha do evento: uma única consulta ao HetrixTools.
        write_state(TIMEOUT_FILE, "MAINTENANCE")
        return "MAINTENANCE"
    count = increment_timeout()
    if count == "MAINTENANCE":
        return "MAINTENANCE"
    elif elapsed < 2:
        return "OUT OF SERVICE"
    elif re.match(r"^[0-9]+$", count) and int(count) <= cfg_int("MAX_TIMEOUT"):
        return "TIMEOUT"
    else:
        return "OUT OF SERVICE"


def maintenance_exit(response):
    """Serviço em manutenção programada: mesmo código em todos os comandos."""
    if response == "MAINTENANCE":
        out("MAINTENANCE")
        sys.exit(26)


def http_unavailable(code):
    """Código HTTP de serviço indisponível: 000, erro de gateway ou página
    de erro do Cloudflare (52x e 530)."""
    return re.match(r"^(000|502|503|504|52[0-9]|530)$", code) is not None


def key_refusal(code, body):
    """Recusa da chave ou do hostname pelo servidor, com o motivo no corpo."""
    reason = body.split("\n", 1)[0]
    return (re.match(r"^(400|403|422|429)$", code) is not None and re.match(
        r"^(INVALID KEY|KEY REVOKED|KEY HTTPS|BANNED|HOSTNAME REQUIRED|SUSPENDED|INVALID FQDN.*)$",
        reason) is not None)


def log_key_refusal(code, body):
    """Registra no syslog (mail.warning) o motivo da recusa, no máximo uma
    vez por minuto."""
    now = int(time.time())
    last = read_first(KEY_REFUSED_FILE)
    if not re.match(r"^[0-9]+$", last) or now - int(last) >= 60:
        write_state(KEY_REFUSED_FILE, str(now), 0o666)
        try:
            import syslog
            syslog.openlog("spfbl", 0, syslog.LOG_MAIL)
            syslog.syslog(syslog.LOG_WARNING,
                          "SPFBL refused this server (%s): HTTP %s %s. Messages pass without filtering. "
                          "Check %s and the SPFBL panel." % (LOCAL_HOSTNAME, code, body.split("\n", 1)[0], SPFBL_CONF))
            syslog.closelog()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# IP de saída das consultas com chave (/tmp/SPFBL_INTERFACE).
# ---------------------------------------------------------------------------
def read_interface():
    ip = read_first(INTERFACE_FILE).split("\n", 1)[0].strip()
    if re.match(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$", ip) or re.match(r"^[0-9A-Fa-f:]+:[0-9A-Fa-f:.]*$", ip):
        return ip
    return ""


def write_interface(ip=""):
    write_state(INTERFACE_FILE, ip, 0o666)


def run_text(args, timeout=None):
    """Saída padrão de um comando externo, como texto; '' se falhar."""
    try:
        process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   stdin=subprocess.DEVNULL)
        try:
            data = process.communicate(timeout=timeout)[0]
        except subprocess.TimeoutExpired:
            process.kill()
            data = process.communicate()[0]
        return data.decode("utf-8", "replace")
    except Exception:
        return ""


def local_ips():
    ips = []
    for line in run_text(["ip", "-o", "addr", "show"]).splitlines():
        field = line.split()
        if len(field) > 3:
            ips.append(field[3].split("/")[0])
    if not ips:
        for line in run_text(["ifconfig"]).splitlines():
            field = line.split()
            if len(field) > 1 and field[0] in ("inet", "inet6"):
                value = field[1].split("/")[0]
                ips.append(value[5:] if value.startswith("addr:") else value)
    return ips


def resolve_all(host, ip_version=""):
    """Os IPs de um nome pela resolução do sistema, sem repetição e na ordem."""
    family = {"4": socket.AF_INET, "6": socket.AF_INET6}.get(ip_version, socket.AF_UNSPEC)
    found = []
    try:
        for info in socket.getaddrinfo(host, None, family, socket.SOCK_STREAM):
            ip = info[4][0].split("%")[0]
            if ip not in found:
                found.append(ip)
    except Exception:
        pass
    return found


def find_interface():
    """Um IP do hostname (DNS) que também esteja nesta máquina. Só roda
    depois de um 422 INVALID FQDN IP_MISMATCH, nunca a cada consulta."""
    mine = local_ips()
    for ip in sorted(set(resolve_all(LOCAL_HOSTNAME, CONFIG["IP_VERSION"]))):
        if ip in mine:
            return ip
    return ""


def is_mismatch(result):
    return result.code == "422" and result.body.split("\n", 1)[0] == "INVALID FQDN IP_MISMATCH"


def key_request_once(url, body, interface, mode, extra, connect_timeout, max_time):
    headers = {
        "X-SPFBL-Interface": mode,
        "Authorization": "Bearer " + CONFIG["SPFBL_KEY"],
        "X-SPFBL-Hostname": LOCAL_HOSTNAME,
    }
    headers.update(version_header())
    headers.update(extra or {})
    return http_request("POST", url, body, headers, connect_timeout, max_time,
                        CONFIG["IP_VERSION"], interface)


def key_request(url, body, extra=None, connect_timeout=None, max_time=None):
    """Requisição com a chave e escolha do IP de saída, como o keyCurl do
    spfbl.sh: sem /tmp/SPFBL_INTERFACE, sai pelo IP do sistema; num 422
    INVALID FQDN IP_MISMATCH, procura nesta máquina um IP do hostname,
    grava e repete saindo por ele; com o arquivo, já sai pelo IP gravado e,
    num novo 422, tenta sem ele; sem IP do hostname na máquina, avisa o
    servidor (none), que tenta confirmar o hostname pelo banner SMTP."""
    if connect_timeout is None:
        connect_timeout = cfg_int("CONNECT_TIMEOUT")
    if max_time is None:
        max_time = cfg_int("QUERY_TIMEOUT")
    saved = read_interface()
    if saved:
        result = key_request_once(url, body, saved, "auto", extra, connect_timeout, max_time)
        if result.code != "000" and not is_mismatch(result):
            return result
    result = key_request_once(url, body, "", "auto", extra, connect_timeout, max_time)
    if not is_mismatch(result):
        if saved and result.code != "000":
            # Sem o IP gravado deu certo: as interfaces foram corrigidas.
            write_interface()
        return result
    found = find_interface()
    if found and found != saved:
        write_interface(found)
        result = key_request_once(url, body, found, "auto", extra, connect_timeout, max_time)
        if not is_mismatch(result):
            return result
    if saved or found:
        write_interface()
    return key_request_once(url, body, "", "none", extra, connect_timeout, max_time)


def tcp_query(host, port, line, secured=False):
    """Uma linha de comando por TCP (o canal do ncat): devolve a resposta."""
    deadline = time.time() + cfg_int("QUERY_TIMEOUT")
    sock = None
    try:
        sock = socket.create_connection((host, int(port)), cfg_int("CONNECT_TIMEOUT"))
        if secured:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        sock.settimeout(max(1.0, deadline - time.time()))
        sock.sendall(raw(line + "\n"))
        chunks = []
        while True:
            sock.settimeout(max(1.0, deadline - time.time()))
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", "replace")
    except Exception:
        return ""
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


def spfbl_query(query):
    """Consulta ao servidor SPFBL: uma linha de comando, a resposta sem as
    quebras finais. Vazio: sem resposta (timeout, fora do ar ou manutenção)."""
    if not CONFIG["SPFBL_KEY"]:
        # Sem chave no spfbl.conf: canal antigo, identificado pelo IP.
        if CONFIG["QUERY_CHANNEL"] == "tcp":
            return tcp_query(CONFIG["IP_SERVIDOR"], CONFIG["PORTA_SERVIDOR"], query,
                             CONFIG["SECURED"] == "true").rstrip("\n")
        result = http_request("POST", CONFIG["URL_SERVIDOR"] + "/spfbl/", raw(query + "\n"),
                              version_header(), cfg_int("CONNECT_TIMEOUT"), cfg_int("QUERY_TIMEOUT"), "4")
        if result.code == "000" or int(result.code) >= 400:
            return ""
        return result.body.rstrip("\n")
    result = key_request(CONFIG["URL_SERVIDOR"] + "/spfbl/", raw(query + "\n"))
    if result.code == "200":
        return result.body.rstrip("\n")
    elif key_refusal(result.code, result.body):
        # Chave ou hostname recusado: a mensagem passa sem filtro.
        #   SPF e CHECK: LAN (mesmo fluxo de uma origem local);
        #   HOLDING: HOLD (mantém congelada; nunca remove);
        #   demais: OUT OF SERVICE (como o serviço fora do ar).
        log_key_refusal(result.code, result.body)
        first = query.split(" ", 1)[0]
        if first in ("SPF", "CHECK"):
            return "LAN"
        elif first == "HOLDING":
            return "HOLD"
        return "OUT OF SERVICE"
    return ""


def answered(response):
    """Trata a resposta vazia como o spfbl.sh: estado do serviço, ou zera o
    contador de timeouts quando houve resposta."""
    if response == "":
        response = empty_response()
        maintenance_exit(response)
    else:
        reset_timeout()
    return response


# ---------------------------------------------------------------------------
# Exim.
# ---------------------------------------------------------------------------
def exim_bin():
    return shutil.which("exim") or shutil.which("exim4")


def exim_call(args, quiet=True):
    """Roda o exim e devolve o código de saída; -1 sem o binário."""
    binary = exim_bin()
    if not binary:
        return -1
    try:
        if quiet:
            return subprocess.call([binary] + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   stdin=subprocess.DEVNULL)
        sys.stdout.flush()
        return subprocess.call([binary] + args, stdin=subprocess.DEVNULL)
    except Exception:
        return -1


def exim_background(args, quiet=True):
    """Roda o exim em segundo plano, sem herdar a saída quando quiet: o Exim
    que chamou não espera a entrega dentro da sessão SMTP."""
    binary = exim_bin()
    if not binary:
        return False
    try:
        if quiet:
            subprocess.Popen([binary] + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, start_new_session=True)
        else:
            sys.stdout.flush()
            subprocess.Popen([binary] + args, stdin=subprocess.DEVNULL, start_new_session=True)
        return True
    except Exception:
        return False


HOLDING_TICKET = re.compile(r"^(?:PASS|SOFTFAIL|NEUTRAL|NONE|WHITE|HOLD|FLAG) (?:https?://.+/)?([0-9a-zA-Z_-]{44,})$")


def exim_ticket(message):
    """O ticket SPFBL guardado nas variáveis de ACL da mensagem (exim -Mvh)."""
    binary = exim_bin()
    if not binary:
        return None
    for line in run_text([binary, "-Mvh", message]).splitlines():
        match = HOLDING_TICKET.match(line)
        if match:
            return match.group(1)
    return None


# ---------------------------------------------------------------------------
# Subassinaturas de link (SL) das vacinas: as URLs do golpe na mensagem.
# Mesmo algoritmo do VaccineLink do servidor e da referência do
# especialista de vacinas (slref.py), conferidos com o ClamAV.
# ---------------------------------------------------------------------------
SL_MARK = "(?#SL)"


def clamav_dirs():
    """As pastas onde a base do ClamAV pode estar, da mais provável à menos."""
    found = []
    if CONFIG["CLAMAV_DB"]:
        found.append(CONFIG["CLAMAV_DB"])
    for conf in ("/etc/clamav/clamd.conf", "/etc/clamd.conf", "/etc/clamd.d/scan.conf",
                 "/usr/local/etc/clamd.conf", "/usr/local/etc/clamav/clamd.conf",
                 "/usr/local/cpanel/3rdparty/etc/clamd.conf", "/etc/clamav/freshclam.conf",
                 "/etc/freshclam.conf"):
        try:
            with open(conf, "r", errors="replace") as stream:
                for line in stream:
                    match = re.match(r"^\s*DatabaseDirectory\s+(\S+)", line)
                    if match and match.group(1) not in found:
                        found.append(match.group(1))
        except (IOError, OSError):
            pass
    for path in ("/var/lib/clamav", "/usr/local/share/clamav", "/var/clamav", "/usr/share/clamav",
                 "/usr/local/cpanel/3rdparty/share/clamav", "/var/db/clamav"):
        if path not in found:
            found.append(path)
    return found


def vaccine_line(name):
    """A linha da vacina no spfbl.ldb da base do ClamAV, ou None."""
    prefix = (name + ";").encode("utf-8")
    for folder in clamav_dirs():
        path = os.path.join(folder, "spfbl.ldb")
        try:
            with open(path, "rb") as stream:
                for line in stream:
                    if line.startswith(prefix):
                        return line.decode("utf-8", "replace").rstrip("\r\n")
            # Achou a base e a vacina não está nela: não procura em outra.
            return None
        except (IOError, OSError):
            continue
    return None


def sl_rules(line):
    """Os (regex, flags) das subassinaturas de link de uma linha de vacina."""
    rules = []
    for sub in line.split(";")[3:]:
        if "/" not in sub:
            continue
        rest = sub.split("/", 1)[1]
        end = rest.rfind("/")
        if end < 0:
            continue
        regex, flags = rest[:end], rest[end + 1:]
        if regex.startswith(SL_MARK):
            rules.append((regex[len(SL_MARK):], flags))
    return rules


def sl_parts(message, depth=0):
    """(tipo, texto) de cada parte de texto, entrando em message/rfc822 e em
    anexos .eml. O texto são os bytes UTF-8 vistos como ISO-8859-1, que é
    como o ClamAV casa (byte a byte)."""
    if depth > 4:
        return
    for part in message.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        try:
            filename = (part.get_filename() or "").lower()
        except Exception:
            filename = ""
        try:
            raw = part.get_payload(decode=True) or b""
        except Exception:
            raw = b""
        if ctype == "message/rfc822" or filename.endswith(".eml"):
            try:
                for item in sl_parts(email.message_from_bytes(raw, policy=policy.compat32), depth + 1):
                    yield item
            except Exception:
                pass
            continue
        if ctype == "application/pdf" or filename.endswith(".pdf") or raw[:5] == b"%PDF-":
            # PDF: bytes crus e cada stream Flate descomprimido (é onde o
            # ClamAV enxerga o /URI).
            yield "pdf", raw.decode("latin-1")
            for match in re.finditer(br"stream\r?\n", raw):
                try:
                    data = zlib.decompressobj().decompress(raw[match.end():match.end() + 4000000], 8000000)
                except Exception:
                    continue
                if b"/URI" in data or b"/uri" in data:
                    yield "pdf", data.decode("latin-1")
            continue
        is_html = ctype == "text/html" or filename.endswith((".html", ".htm", ".shtml", ".xhtml"))
        if not (is_html or ctype.startswith("text/")):
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = raw.decode(charset, "replace")
        except LookupError:
            text = raw.decode("utf-8", "replace")
        if is_html:
            text = re.sub(r"<!--[\s\S]*?-->", "", text)
            text = html.unescape(text)
            # O ClamAV junta espaços e quebras de linha num espaço só.
            text = re.sub(r"\s+", " ", text)
        yield ("html" if is_html else "text"), text.encode("utf-8", "replace").decode("latin-1")


def sl_extract(text, start):
    """A URL a partir do começo do match: o primeiro http até o terminador
    do contêiner (aspas, parêntese do /URI, espaço etc.)."""
    index = text.lower().find("http", start)
    if index < 0 or index - start > 400:
        return None
    head = text[start:index]
    if re.search(r"/URI\s*\($", head, re.I):
        end = re.compile(r"(?<!\\)\)")
    elif head.endswith('"') or head.endswith("'"):
        end = re.compile(re.escape(head[-1]))
    elif re.search(r"(href|action|url)\s*=\s*$", head, re.I):
        end = re.compile(r"[\s>\"']")
    else:
        end = re.compile(r"[\s<>\"')\]]")
    match = end.search(text, index)
    url = text[index:match.start() if match else len(text)]
    # O navegador ignora quebras dentro da URL e os espaços das pontas.
    url = re.sub(r"[\r\n\t]", "", url).strip()
    return url.encode("latin-1").decode("utf-8", "replace")


def sl_urls(rule_line, eml_bytes):
    """As URLs que as SLs de uma vacina apontam numa mensagem, sem repetição
    e na ordem em que aparecem."""
    rules = sl_rules(rule_line)
    if not rules:
        return []
    message = email.message_from_bytes(eml_bytes, policy=policy.compat32)
    parts = list(sl_parts(message))
    urls = []
    for regex, flags in rules:
        mask = 0
        for flag in flags:
            mask |= {"i": re.I, "s": re.S, "m": re.M, "x": re.X}.get(flag, 0)
        try:
            compiled = re.compile(regex, mask)
        except Exception:
            # Regex que este Python não entende: a SL fica sem URL.
            continue
        for kind, text in parts:
            for match in compiled.finditer(text):
                url = sl_extract(text, match.start())
                if url and url not in urls:
                    urls.append(url)
    return urls


class ExtractTimeout(Exception):
    pass


def vaccine_urls(signature, file_path):
    """As URLs do golpe para mandar no MALWARE2: só vacina SPFBL.Phishing.*,
    com a base do ClamAV e a mensagem à mão. Qualquer falha devolve lista
    vazia, e o comando sai como antes."""
    name = signature[:-11] if signature.endswith(".UNOFFICIAL") else signature
    if not name.startswith("SPFBL.Phishing."):
        return []

    def expired(signum, frame):
        raise ExtractTimeout()

    previous = None
    try:
        previous = signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, EXTRACT_TIMEOUT)
    except Exception:
        previous = None
    try:
        if os.path.getsize(file_path) > EXTRACT_MAX_BYTES:
            return []
        line = vaccine_line(name)
        if line is None:
            return []
        with open(file_path, "rb") as stream:
            data = stream.read()
        if data.startswith(b"From "):
            # EML puro: descarta a linha separadora do MBOX, se houver.
            data = data.split(b"\n", 1)[1] if b"\n" in data else b""
        urls = []
        for url in sl_urls(line, data):
            if len(url) <= 2048 and re.match(r"^https?://[^\s<>\"']+$", url, re.I) and url not in urls:
                urls.append(url)
                if len(urls) >= MALWARE_URL_MAX:
                    break
        return urls
    except Exception:
        return []
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if previous is not None:
                signal.signal(signal.SIGALRM, previous)
        except Exception:
            pass


def scan_file(queue_id, spool):
    """O arquivo da mensagem que o Exim grava para o antivírus na ACL de DATA."""
    spools = [spool] if spool else ["/var/spool/exim", "/var/spool/exim4"]
    for folder in spools:
        path = "%s/scan/%s/%s.eml" % (folder, queue_id, queue_id)
        if os.path.isfile(path):
            return path
    return None


# ---------------------------------------------------------------------------
# Comandos das ACLs do Exim.
# ---------------------------------------------------------------------------
def cmd_query(args):
    """query <ip> <email> <helo> <recipient> [exists]

    A saída deve ser incorporada ao cabeçalho Received-SPFBL da mensagem.
    Códigos de saída: 0 não especificado; 1 NEUTRAL; 2 PASS; 3 FAIL;
    4 SOFTFAIL; 5 NONE; 6 erro temporário; 7 erro permanente; 8 LISTED;
    9 timeout; 10 BLOCKED; 11 SPAMTRAP; 12 GREYLIST; 13 NXDOMAIN;
    14 INVALID; 15 LAN; 16 FLAG; 17 WHITE; 18 HOLD; 19 INEXISTENT;
    20 out of service; 21 NXSENDER; 22 BANNED; 23 liberada; 24 removida;
    25 não encontrada; 26 manutenção programada.
    """
    if len(args) < 5:
        banner()
        out("Invalid Parameters. Syntax: %s query ip email helo recipient" % sys.argv[0])
        return 0
    ip, sender, helo, recipient = args[1], args[2], args[3], args[4]
    exists = args[5] if len(args) > 5 else ""
    if ip in ("127.0.0.1", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1"):
        # Origem localhost: responde LAN sem consultar o servidor.
        qualifier = "LAN"
    else:
        qualifier = answered(spfbl_query("SPF '%s' '%s' '%s' '%s' %s" % (ip, sender, helo, recipient, exists)))
    out(qualifier)
    if qualifier == "OUT OF SERVICE":
        return 20
    elif qualifier == "TIMEOUT":
        return 9
    elif qualifier == "NXDOMAIN":
        return 13
    elif qualifier == "NXSENDER":
        return 21
    elif qualifier == "BANNED":
        return 22
    elif qualifier == "GREYLIST":
        return 12
    elif qualifier == "INVALID":
        return 14
    elif qualifier.startswith("INVALID "):
        return 7
    elif qualifier == "LAN":
        return 15
    elif qualifier.startswith("FLAG"):
        return 16
    elif qualifier.startswith("HOLD"):
        return 18
    elif qualifier == "SPAMTRAP":
        return 11
    elif qualifier == "INEXISTENT":
        return 19
    elif qualifier.startswith("BLOCKED"):
        return 10
    elif qualifier.startswith("LISTED"):
        return 8
    elif qualifier in ("TOO MANY CONNECTIONS", "HOST NOT FOUND"):
        return 6
    elif qualifier.startswith("ERROR: "):
        return 7
    elif qualifier.startswith("NONE "):
        return 5
    elif qualifier.startswith("PASS "):
        return 2
    elif qualifier.startswith("WHITE "):
        return 17
    elif qualifier.startswith("FAIL "):
        # FAIL com ticket: está em whitelist; como se fosse SOFTFAIL.
        return 4
    elif qualifier == "FAIL":
        return 3
    elif qualifier.startswith("SOFTFAIL "):
        return 4
    elif qualifier.startswith("NEUTRAL "):
        return 1
    match = re.match(r"^RELEASE\s(.+)$", qualifier)
    if match:
        if exim_call(["-Mt", match.group(1)]) == 0:
            # Entrega na hora, em segundo plano.
            exim_background(["-M", match.group(1)])
            return 23
        return 25
    match = re.match(r"^REMOVE\s(.+)$", qualifier)
    if match:
        return 24 if exim_call(["-Mrm", match.group(1)]) == 0 else 25
    match = re.match(r"^RETRY\s@([A-Za-z0-9._-]+)\s*$", qualifier)
    if match:
        # Descarga da fila de um domínio do gateway: o servidor de destino
        # voltou a receber.
        return 23 if exim_background(["-Rf", "@" + match.group(1)]) else 25
    match = re.match(r"^RETRY\s([0-9A-Za-z-]+)\s*$", qualifier)
    if match:
        # Nova tentativa de entrega pedida pelo usuário: só se a mensagem
        # ainda está na fila.
        if exim_call(["-Mvh", match.group(1)]) == 0 and exim_background(["-M", match.group(1)]):
            return 23
        return 25
    return 0


def content_exit(response, scan):
    """Código de saída dos comandos header e scan."""
    if response == "OUT OF SERVICE":
        return 4
    elif response == "TIMEOUT":
        return 2
    elif response == "CLEAR":
        return 0
    elif response == "WHITE":
        return 17
    elif response == "REJECT":
        return 5
    elif response == "FLAG":
        return 6
    elif response == "HOLD":
        return 7
    elif response == "GREYLIST" and not scan:
        # Prazo do servidor esgotado: o Exim adia.
        return 12
    elif response.startswith("BLOCKED"):
        return 1
    elif response == "ERROR" and scan:
        return 255
    return 3


def cmd_header(args):
    """header <ticket> 'From:..' 'Reply-To:..' 'Message-ID:..' 'Date:..'
    'Subject:..' 'List-Unsubscribe:..' 'Queue-ID:..' ['Length:<bytes>']

    Códigos de saída: 0 nenhum bloqueio; 1 bloqueado; 2 timeout; 3 consulta
    inválida; 4 out of service; 5 rejeitada pelo conteúdo; 6 marcar como
    SPAM; 7 congelar; 12 greylisting; 17 lista branca; 26 manutenção.
    """
    if len(args) < 3:
        banner()
        out("Faltando parametro(s).\nSintaxe: %s header <ticket> 'From:[<from>]' 'Reply-To:[<replyto>]' "
            "'Message-ID:[<messageid>]' 'In-Reply-To:[<inreplyto>]' 'Date:[<date>]' 'Subject:[<subject>]' "
            "'List-Unsubscribe:[<url>]' 'Queue-ID:[<queueid>]' ['Length:<bytes>']" % sys.argv[0])
        return 0
    field = [args[index] if len(args) > index else "" for index in range(1, 9)]
    length = args[9] if len(args) > 9 else ""
    query = "HEADER " + " ".join(field) + ((" " + length) if length else "")
    response = answered(spfbl_query(query))
    out(response)
    return content_exit(response, False)


def cmd_malware(args):
    """malware|malware2 <ticket ou arquivo> <assinatura> [<queueid> [<spool>]]

    Registra a detecção do antivírus como reclamação. O malware2 aceita a
    resposta HOLD e só é enviado com DEEP_ANALYSIS=true; sem isso, sai o
    MALWARE. Com o Queue-ID (e, opcional, o $spool_directory), o malware2
    de uma vacina SPFBL.Phishing.* manda junto as URLs do golpe.

    Códigos de saída: 0 enviado; 1 arquivo inexistente; 2 arquivo sem
    ticket; 3 erro no envio; 4 timeout; 5 parâmetro inválido; 6 ticket
    inválido; 7 aceitar por exceção; 8 reter para a análise profunda (só
    malware2); 26 manutenção.
    """
    if len(args) < 2:
        banner()
        out("Invalid Parameters. Syntax: %s %s [ticketid or file] [signature]" % (sys.argv[0], args[0]))
        return 0
    command = "MALWARE2" if args[0] == "malware2" and CONFIG["DEEP_ANALYSIS"] == "true" else "MALWARE"
    target = args[1]
    signature = args[2] if len(args) > 2 else ""
    url = None
    ticket = None
    if re.match(r"^https?://.+/[a-zA-Z0-9%_-]{44,}$", target):
        # O parâmetro é uma URL de denúncia SPFBL.
        url = target
    elif re.match(r"^(https?://.+/)?[a-zA-Z0-9/+=_;-]{44,}$", target):
        # O parâmetro é um ticket SPFBL (ou um conjunto deles).
        ticket = target
    elif os.path.isfile(target):
        content = ""
        try:
            with open(target, "r", errors="replace") as stream:
                content = stream.read()
        except (IOError, OSError):
            pass
        match = re.search(r"^Received-SPFBL: (?:PASS|SOFTFAIL|NEUTRAL|NONE|WHITE|FLAG|HOLD) ([0-9a-zA-Z+/=]+)$",
                          content, re.M)
        if match:
            ticket = match.group(1)
        else:
            match = re.search(
                r"^Received-SPFBL: (?:PASS|SOFTFAIL|NEUTRAL|NONE|WHITE|FLAG|HOLD) (https?://.+/[0-9a-zA-Z+/=]+)$",
                content, re.M)
            if not match:
                out("Nenhum ticket SPFBL foi encontrado na mensagem.")
                return 2
            url = match.group(1)
    else:
        out("O parâmetro passado não corresponde a um arquivo nem a um ticket.")
        return 5
    if url is None:
        if not ticket:
            out("Ticket SPFBL inválido.")
            return 6
        urls = []
        if command == "MALWARE2" and len(args) > 3 and QUEUE_ID_RE.match(args[3]) and " " not in signature.strip():
            # URLs do golpe pela subassinatura de link da vacina (4.0).
            path = scan_file(args[3], args[4] if len(args) > 4 else "")
            if path is not None:
                urls = vaccine_urls(signature.strip(), path)
        query = "%s %s %s" % (command, ticket, signature)
        if urls:
            query += " " + " ".join(urls)
        resposta = spfbl_query(query)
        if resposta == "":
            resposta = empty_response()
            maintenance_exit(resposta)
            out("A reclamação SPFBL não foi enviada por timeout.")
            return 4
        elif resposta.startswith("OK"):
            out("Reclamação SPFBL enviada com sucesso.")
            return 0
        elif resposta == "ACCEPT":
            out("Reclamação ignorada por exceção.")
            return 7
        elif resposta.startswith("HOLD"):
            # Só o MALWARE2 responde HOLD.
            out("Malware ignorado pelo usuário: reter a mensagem para a análise profunda.")
            return 8
        elif resposta == "ERROR: DECRYPTION":
            out("Ticket SPFBL inválido.")
            return 6
        out("A reclamação SPFBL não foi enviada: " + resposta)
        return 3
    # Reclamação pela URL de denúncia (HTTP PUT), como no spfbl.sh.
    result = http_request("PUT", url, None, version_header(), cfg_int("CONNECT_TIMEOUT"), 30)
    resposta = result.body.rstrip("\n")
    if http_unavailable(result.code):
        maintenance_exit(empty_response())
        out("A reclamação SPFBL não foi enviada por timeout.")
        return 4
    reset_timeout()
    if resposta.startswith("OK"):
        out("Reclamação SPFBL enviada com sucesso.")
        return 0
    elif resposta == "ERROR: DECRYPTION":
        out("Ticket SPFBL inválido.")
        return 6
    out("A reclamação SPFBL não foi enviada: " + resposta)
    return 3


def cmd_scan(args):
    """scan <queueid> [spool_directory] [ticketset]

    Envia a mensagem completa, ainda na ACL de DATA do Exim, para inspeção
    no SPFBL via HTTPS. Códigos de saída como os do header, mais 255 (erro
    no processamento do servidor).
    """
    if len(args) < 2:
        banner()
        out("Faltando parametro(s).\nSintaxe: %s scan <queueid> [spool_directory] [ticketset]" % sys.argv[0])
        return 0
    queue_id = args[1]
    spool = args[2] if len(args) > 2 and args[2] else "/var/spool/exim"
    path = "%s/scan/%s/%s.eml" % (spool, queue_id, queue_id)
    # Cada ticket reduzido ao último segmento e só com caracteres de ticket,
    # para o cabeçalho HTTP ficar curto e sem caractere estranho.
    tickets = []
    for item in (args[3] if len(args) > 3 else "").split(";"):
        item = re.sub(r"[^A-Za-z0-9_=-]", "", item.rsplit("/", 1)[-1])
        if item:
            tickets.append(item)
    headers = {"Content-Type": "message/rfc822", "Content-Encoding": "gzip"}
    if tickets:
        headers["X-SPFBL-Tickets"] = ";".join(tickets)
    # O servidor liga a análise profunda quando o cabeçalho falta: para
    # desligar, o "false" precisa ir explícito.
    headers["X-SPFBL-Deep-Analysis"] = "true" if CONFIG["DEEP_ANALYSIS"] == "true" else "false"
    if not QUEUE_ID_RE.match(queue_id):
        response = "INVALID QUEUE-ID"
    elif not os.path.isfile(path):
        response = "NOT FOUND"
    else:
        try:
            with open(path, "rb") as stream:
                data = stream.read()
        except (IOError, OSError):
            data = b""
        if data.startswith(b"From "):
            # EML puro: descarta a linha separadora "From " do MBOX.
            data = data.split(b"\n", 1)[1] if b"\n" in data else b""
        buffer = io.BytesIO()
        with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as packed:
            packed.write(data)
        body = buffer.getvalue()
        url = "%s/scan/%s" % (CONFIG["URL_SERVIDOR"], queue_id)
        if CONFIG["SPFBL_KEY"]:
            result = key_request(url, body, headers)
        else:
            headers.update(version_header())
            result = http_request("POST", url, body, headers, cfg_int("CONNECT_TIMEOUT"),
                                  cfg_int("QUERY_TIMEOUT"), "4")
        response = result.body.rstrip("\n")
        if CONFIG["SPFBL_KEY"] and key_refusal(result.code, response):
            # Chave ou hostname recusado: a mensagem passa sem filtro.
            log_key_refusal(result.code, response)
            response = "OUT OF SERVICE"
        elif http_unavailable(result.code) or (response == "" and result.code == "200"):
            # Sem conexão, timeout ou página de erro do Cloudflare.
            response = empty_response()
            maintenance_exit(response)
        elif response == "":
            # Recusa do próprio SPFBL (400, 403, 413): o serviço respondeu.
            reset_timeout()
            response = "INVALID"
        else:
            reset_timeout()
    out(response)
    return content_exit(response, True)


def holding_one(message, background):
    """Decide uma mensagem congelada pelo ticket dela. Devolve False se a
    mensagem não tem ticket."""
    ticket = exim_ticket(message)
    if ticket is None:
        return False
    response = spfbl_query("HOLDING " + ticket)
    run = exim_background if background else exim_call
    if response == "":
        # Manter a mensagem congelada.
        if empty_response() == "MAINTENANCE":
            out("SPFBL under maintenance: message %s keep frozen." % message)
        else:
            out("Message %s keep frozen." % message)
    elif response == "WHITE":
        # Liberar a mensagem congelada e entregar imediatamente.
        run(["-Mt", message], False)
        exim_background(["-M", message], False)
    elif response in ("ACCEPT", "FLAG"):
        # Liberar a mensagem congelada.
        run(["-Mt", message], False)
    elif response in ("ERROR", "HOLD"):
        # Manter a mensagem congelada.
        out("Message %s keep frozen." % message)
    else:
        # Remover a mensagem congelada.
        run(["-Mrm", message], False)
    return True


def cmd_holding(args):
    """holding [queueid]

    Sem parâmetro (cron, de hora em hora): percorre as mensagens congeladas
    e, pelo ticket de cada uma, libera, remove ou mantém. Com o Queue-ID:
    decide só aquela mensagem (sinal RELEASE/REMOVE do servidor).
    """
    if len(args) == 1:
        run = True
        if os.path.isfile(HOLDING_FILE):
            try:
                run = time.time() - os.path.getmtime(HOLDING_FILE) > 3600
            except OSError:
                run = True
        if run:
            try:
                open(HOLDING_FILE, "a").close()
                os.utime(HOLDING_FILE, None)
            except (IOError, OSError):
                pass
            try:
                exiqgrep = shutil.which("exiqgrep")
                if exiqgrep:
                    for message in run_text([exiqgrep, "-z", "-i"]).split():
                        if QUEUE_ID_RE.match(message):
                            holding_one(message, False)
            finally:
                try:
                    os.remove(HOLDING_FILE)
                except OSError:
                    pass
        return 0
    elif len(args) == 2 and QUEUE_ID_RE.match(args[1]):
        if holding_one(args[1], True):
            return 0
        out("Message %s not found." % args[1])
        return 1
    return 0


# ---------------------------------------------------------------------------
# Comandos do instalador, do cron e do administrador.
# ---------------------------------------------------------------------------
def cmd_version(args):
    """version: a versão deste script e a do sistema SPFBL no servidor.

    Códigos de saída: 0 versão adquirida; 1 erro; 2 timeout; 3 out of
    service; 26 manutenção programada.
    """
    response = answered(spfbl_query("VERSION"))
    out("spfbl.py script version: v" + VERSION)
    if response.startswith("SPFBL-"):
        out("SPFBL system version: " + response)
    else:
        out("SPFBL system version: unavailable (%s)" % response)
    if response == "OUT OF SERVICE":
        return 3
    elif response == "TIMEOUT":
        return 2
    elif response.startswith("SPFBL-"):
        return 0
    return 1


def cmd_firewall(args):
    """firewall: o script de firewall montado pelo SPFBL (porta de
    administração). Códigos de saída: 0 adquirido; 1 erro; 2 timeout;
    3 out of service; 26 manutenção."""
    response = tcp_query(CONFIG["IP_ADMIN"], CONFIG["PORTA_ADMIN"], "FIREWALL",
                         CONFIG["SECURED"] == "true").rstrip("\n")
    response = answered(response)
    out(response)
    if response == "OUT OF SERVICE":
        return 3
    elif response == "TIMEOUT":
        return 2
    elif response.startswith("#!/bin/bash"):
        return 0
    return 1


# ---- diagnose --------------------------------------------------------------
DIAG_PROBLEMS = []
CLOUDFLARE_V4 = ("173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
                 "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
                 "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")


def diag_host():
    host = CONFIG["URL_SERVIDOR"][len("https://"):].split("/", 1)[0]
    return host.split(":", 1)[0]


def diag_port():
    host = CONFIG["URL_SERVIDOR"][len("https://"):].split("/", 1)[0]
    return host.rsplit(":", 1)[1] if ":" in host else "443"


def spfbl_status():
    """Estado do SPFBL no monitor da HetrixTools (o mesmo do
    status.spfbl.net): maint, up, down ou unknown."""
    status = hetrix_status(5, 10)
    if re.search(r'"monitor_status"\s*:\s*"maint"', status):
        return "maint"
    match = re.search(r'"uptime_status"\s*:\s*"(up|down)"', status)
    return match.group(1) if match else "unknown"


def spfbl_status_line(status):
    if status == "up":
        return "SPFBL is online (status.spfbl.net)."
    elif status == "down":
        return ("SPFBL is offline (status.spfbl.net): nothing to fix on this server; "
                "the messages pass unfiltered until it is back.")
    elif status == "maint":
        return "SPFBL is under scheduled maintenance (status.spfbl.net)."
    return "SPFBL status unknown: this server could not reach status.spfbl.net either."


def diag_problem(text, lines):
    DIAG_PROBLEMS.append(text)
    lines.append("   PROBLEM: " + text)


def ipv4_in(ip, cidr):
    try:
        net, bits = cidr.split("/")
        mask = (0xFFFFFFFF << (32 - int(bits))) & 0xFFFFFFFF
        value = struct.unpack("!I", socket.inet_aton(ip))[0]
        base = struct.unpack("!I", socket.inet_aton(net))[0]
        return value & mask == base & mask
    except Exception:
        return False


def is_cloudflare(ip):
    """O matrix.spfbl.net fica sempre atrás da Cloudflare: outro IP indica
    /etc/hosts ou um DNS respondendo outra coisa."""
    if ":" in ip:
        return re.match(r"^(2400:cb00|2606:4700|2803:f800|2405:b500|2405:8100|2c0f:f248|2a06:98c[0-7]):",
                        ip.lower()) is not None
    return any(ipv4_in(ip, cidr) for cidr in CLOUDFLARE_V4)


def diag_resolvers():
    """Servidores DNS usados de fato. Com o systemd-resolved, o 127.0.0.53
    esconde os reais, que ficam em /run/systemd/resolve/resolv.conf."""
    path = "/etc/resolv.conf"
    try:
        with open(path, "r", errors="replace") as stream:
            text = stream.read()
        if re.search(r"^\s*nameserver\s+127\.0\.0\.53", text, re.M) and os.access(
                "/run/systemd/resolve/resolv.conf", os.R_OK):
            path = "/run/systemd/resolve/resolv.conf"
            with open(path, "r", errors="replace") as stream:
                text = stream.read()
    except (IOError, OSError):
        return []
    servers = []
    for line in text.splitlines():
        field = line.split()
        if len(field) > 1 and field[0] == "nameserver" and field[1] not in servers:
            servers.append(field[1])
    return servers


def diag_dns_query(server, host):
    """Pergunta ao DNS o registro A do servidor SPFBL, esperando no máximo 3
    segundos, por UDP e sem dependência. Saída: OK <respostas>, EMPTY,
    ERROR <status> ou TIMEOUT."""
    try:
        qname = b"".join(struct.pack("B", len(label)) + label.encode("ascii") for label in host.split("."))
        packet = b"\x53\x50\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x00\x01\x00\x01"
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(3)
            sock.sendto(packet, (server.split("%")[0], 53))
            reply = sock.recvfrom(512)[0]
        finally:
            sock.close()
    except Exception:
        return "TIMEOUT"
    if len(reply) < 12:
        return "TIMEOUT"
    rcode = reply[3] & 15
    answers = reply[6] * 256 + reply[7]
    if rcode != 0:
        return "ERROR " + {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}.get(
            rcode, "RCODE%d" % rcode)
    return ("OK %d" % answers) if answers > 0 else "EMPTY"


def resolve_timed(host, ip_version, limit=30):
    """(IPs, milissegundos) da resolução do sistema, com prazo."""
    holder = []
    started = time.time()
    worker = threading.Thread(target=lambda: holder.append(resolve_all(host, ip_version)))
    worker.daemon = True
    worker.start()
    worker.join(limit)
    return (holder[0] if holder else []), int((time.time() - started) * 1000)


def diag_https(version, ip):
    """HTTPS ao servidor SPFBL num IP, sem DNS no caminho."""
    return http_request("GET", CONFIG["URL_SERVIDOR"] + "/whatsmyip/", None, version_header(), 5, 15,
                        version, "", ip)


def curl_error(rc):
    return {5: "the proxy could not be resolved", 6: "the name could not be resolved",
            7: "the connection was refused or there is no route", 28: "no answer in time (timeout)",
            35: "the TLS handshake failed", 51: "the certificate could not be verified",
            60: "the certificate could not be verified", 52: "the connection was closed with no answer",
            56: "the connection was closed with no answer"}.get(rc, "curl error %d" % rc)


def diag_key_reason(body):
    name = LOCAL_HOSTNAME
    if body == "INVALID FQDN NO_ADDRESS":
        return "the hostname %s has no A/AAAA record in DNS. Create it with the IP of this server." % name
    elif body == "INVALID FQDN IP_MISMATCH":
        return ("the DNS of %s does not point to the IP this server uses to reach SPFBL. "
                "Fix the A/AAAA record." % name)
    elif body == "INVALID FQDN GENERIC":
        return "%s is a generic provider name. Set a hostname of its own on this server." % name
    elif body == "INVALID FQDN RESERVED_IP":
        return "this server reaches SPFBL from a private or reserved IP."
    elif body.startswith("INVALID FQDN"):
        return "the hostname %s is invalid. Set the full hostname (FQDN) of this server." % name
    elif "KEY REVOKED" in body:
        return ("the SPFBL access key was revoked or expired. Create a new key in the SPFBL panel and run "
                "spfbl.irondome.sh (option Change the SPFBL access key).")
    elif "INVALID KEY" in body or "KEY HTTPS" in body:
        return ("the SPFBL access key is invalid. Create a new key in the SPFBL panel and run "
                "spfbl.irondome.sh (option Change the SPFBL access key).")
    elif "BANNED" in body:
        return "too many failures from this IP. Wait a few minutes."
    elif body == "HOSTNAME REQUIRED":
        return "this server has no hostname. Set its full hostname (FQDN)."
    return "unexpected answer: " + body


def diagnose():
    """Diagnóstico somente leitura da conexão deste servidor com o SPFBL.
    Devolve (código, linhas): 0 sem problema encontrado, 1 com problema."""
    del DIAG_PROBLEMS[:]
    lines = []
    host = diag_host()
    port = diag_port()
    status = spfbl_status()
    lines.append("SPFBL v%s - connection diagnosis of %s (nothing is changed)" % (VERSION, LOCAL_HOSTNAME))
    lines.append(spfbl_status_line(status))
    lines.append("")

    # 1. /etc/hosts: uma linha para *.spfbl.net fixa um IP, geralmente
    # antigo, e passa por cima do DNS.
    lines.append("[1/7] /etc/hosts")
    pattern = re.compile(r"(^|\s)([a-z0-9-]+\.)*%s(\s|$)|(^|\s)([a-z0-9-]+\.)*spfbl\.net(\s|$)" % re.escape(host),
                         re.I)
    fixed = []
    try:
        with open("/etc/hosts", "r", errors="replace") as stream:
            for line in stream:
                line = line.rstrip("\n")
                if not re.match(r"^\s*#", line) and pattern.search(line):
                    fixed.append(line)
    except (IOError, OSError):
        pass
    if fixed:
        for line in fixed:
            lines.append("   " + line)
        diag_problem("/etc/hosts fixes an IP for %s. Remove that line: DNS gives the right IPs." % host, lines)
    else:
        lines.append("   OK: no line for %s." % host)

    # 2. Cada DNS sozinho: um DNS morto faz toda consulta esperar o tempo
    # dele antes de o próximo responder.
    lines.append("[2/7] DNS servers")
    servers = diag_resolvers()
    if not servers:
        diag_problem("No DNS server (nameserver) in /etc/resolv.conf.", lines)
    for server in servers:
        started = time.time()
        result = diag_dns_query(server, host)
        ms = int((time.time() - started) * 1000)
        if result.startswith("OK"):
            lines.append("   %s: OK (%d ms)" % (server, ms))
            if ms > 1000:
                diag_problem("The DNS server %s is slow (%d ms). Check it or replace it in /etc/resolv.conf."
                             % (server, ms), lines)
        elif result == "TIMEOUT":
            lines.append("   %s: no answer" % server)
            diag_problem("The DNS server %s does not answer. Fix it or remove it from /etc/resolv.conf: "
                         "every lookup waits for it before the next one." % server, lines)
        elif result == "EMPTY":
            lines.append("   %s: empty answer" % server)
            diag_problem("The DNS server %s has no address for %s. Check its filters or replace it."
                         % (server, host), lines)
        else:
            reason = result[len("ERROR "):] if result.startswith("ERROR ") else result
            lines.append("   %s: %s" % (server, reason))
            diag_problem("The DNS server %s answers %s for %s. Check it or replace it." % (server, reason, host),
                         lines)
    try:
        with open("/etc/resolv.conf", "r", errors="replace") as stream:
            options = [line.rstrip("\n") for line in stream if re.match(r"^\s*options", line)]
        if options:
            lines.append("   /etc/resolv.conf: " + "\n".join(options))
    except (IOError, OSError):
        pass

    # 3. A resolução do sistema (/etc/hosts e DNS, na ordem do
    # /etc/nsswitch.conf).
    lines.append("[3/7] Name resolution of this server")
    ips4, ms = resolve_timed(host, "4")
    if not ips4:
        lines.append("   IPv4: not resolved (%d ms)" % ms)
        diag_problem("This server cannot resolve %s. Check the DNS servers above." % host, lines)
    else:
        lines.append("   IPv4: %s (%d ms)" % (" ".join(ips4), ms))
        if ms > 2000:
            diag_problem("Resolving %s takes %d ms: each query gives up after a few seconds counting the lookup. "
                         "A DNS server above is dead or slow." % (host, ms), lines)
        if host == "matrix.spfbl.net":
            for ip in ips4:
                if not is_cloudflare(ip):
                    diag_problem("%s resolves to %s, which is not an SPFBL (Cloudflare) IP. "
                                 "Check /etc/hosts and the DNS servers." % (host, ip), lines)
    ips6 = [ip for ip in resolve_timed(host, "6")[0] if ":" in ip and not ip.startswith("::ffff:")]
    if ips6:
        lines.append("   IPv6: " + " ".join(ips6))
    else:
        lines.append("   IPv6: not resolved")

    # 4. HTTPS direto em cada IP: separa a rede do DNS.
    lines.append("[4/7] HTTPS to " + host)
    ok4 = ok6 = False
    last = HttpResult()
    remote_date = ""
    if not ips4:
        lines.append("   IPv4: not tested (name not resolved).")
    for label, version, ips in (("IPv4", "4", ips4), ("IPv6", "6", ips6)):
        if version == "6":
            routed = False
            if ips6:
                try:
                    routed = subprocess.call(["ip", "-6", "route", "get", "2606:4700::1"],
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
                except Exception:
                    routed = False
            if not routed:
                lines.append("   IPv6: no route on this server (the queries use IPv4).")
                continue
        good = False
        for ip in ips:
            last = diag_https(version, ip)
            if last.headers.get("date"):
                remote_date = last.headers["date"]
            body = re.sub(r"[^0-9a-fA-F:.]", "", last.body.split("\n", 1)[0])
            if last.rc == 0 and last.code != "000" and (re.match(r"^[0-9.]+$", body) or ":" in body):
                good = True
                lines.append("   %s %s: OK (%.6fs), this server goes out as %s" % (label, ip, last.connect, body))
            elif last.rc == 0 and last.code != "000":
                lines.append("   %s %s: HTTP %s" % (label, ip, last.code))
            else:
                lines.append("   %s %s: %s" % (label, ip, curl_error(last.rc)))
            if good:
                break
        if version == "4":
            ok4 = good
        else:
            ok6 = good
            if not good:
                lines.append("   IPv6 has a route here but does not reach SPFBL: the queries use IPv4.")
    if not ok4 and not ok6 and (ips4 or ips6):
        if status == "down":
            # O SPFBL caiu: a falha não é deste servidor.
            diag_problem("SPFBL is offline (status.spfbl.net). Nothing to fix here: wait until it is back.", lines)
        elif re.match(r"^(52[0-9]|530|502|503|504)$", last.code):
            if status == "maint":
                diag_problem("SPFBL is under scheduled maintenance (https://status.spfbl.net).", lines)
            else:
                diag_problem("Cloudflare answers, but SPFBL does not (HTTP %s)." % last.code, lines)
        elif last.rc in (51, 60):
            diag_problem("The certificate of %s could not be verified. Check the clock of this server and "
                         "update the CA certificates (ca-certificates)." % host, lines)
        elif last.rc == 35:
            diag_problem("The TLS handshake with %s fails. A proxy or firewall inspecting HTTPS, or a very old "
                         "OpenSSL, is in the way." % host, lines)
        else:
            diag_problem("This server does not reach %s on port %s (%s). Allow outgoing TCP %s in the firewall."
                         % (host, port, curl_error(last.rc), port), lines)

    # 5. Relógio: data errada quebra o TLS.
    lines.append("[5/7] Clock")
    skew = None
    if remote_date:
        try:
            skew = int(time.time() - email.utils.parsedate_to_datetime(remote_date).timestamp())
        except Exception:
            skew = None
    if skew is None:
        lines.append("   Not checked: no answer from SPFBL. Local time: "
                     + time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()))
    elif abs(skew) > 300:
        lines.append("   This server is %ds off SPFBL." % skew)
        diag_problem("The clock of this server is %d seconds off. Turn on NTP: timedatectl set-ntp true"
                     % abs(skew), lines)
    else:
        lines.append("   OK: %ds off SPFBL." % skew)

    # 6. Proxy e firewall: as consultas seguem o https_proxy; o CSF bloqueia
    # as portas de saída fora do TCP_OUT.
    lines.append("[6/7] Proxy and firewall")
    proxies = []
    for name in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        value = os.environ.get(name, "")
        if value.strip() and value not in proxies:
            proxies.append(value)
    for value in proxies:
        lines.append("   the queries go through the proxy %s (environment)." % value)
    if not proxies:
        lines.append("   No proxy for the queries.")
    try:
        with open("/etc/csf/csf.conf", "r", errors="replace") as stream:
            tcp_out = [line.rstrip("\n") for line in stream if re.match(r"^\s*TCP_OUT\s*=", line)]
        if tcp_out:
            if re.search(r'[",]443[",]', tcp_out[0]):
                lines.append("   CSF: outgoing TCP 443 allowed.")
            else:
                lines.append("   CSF: " + tcp_out[0])
                diag_problem("CSF does not allow outgoing TCP 443 (TCP_OUT). Add 443 to TCP_OUT in "
                             "/etc/csf/csf.conf and run: csf -r", lines)
    except (IOError, OSError):
        pass

    # 7. A consulta de verdade, com a chave de acesso e o hostname: mostra a
    # recusa da chave (revogada, inválida) e do hostname (DNS).
    lines.append("[7/7] Query with the access key")
    if not CONFIG["SPFBL_KEY"]:
        lines.append("   No access key in %s: this server queries by IP (legacy)." % SPFBL_CONF)
        result = spfbl_query("VERSION")
        if result.startswith("SPFBL-"):
            lines.append("   OK: " + result)
        else:
            diag_problem("The query by IP does not work. Update Irondome (option Update) to use an SPFBL "
                         "access key.", lines)
    else:
        result = key_request(CONFIG["URL_SERVIDOR"] + "/spfbl/", b"VERSION\n", None, 5, 30)
        body = result.body.rstrip("\n").split("\n", 1)[0]
        if result.code == "200" and body.startswith("SPFBL-"):
            lines.append("   OK: %s (hostname %s)" % (body, LOCAL_HOSTNAME))
        elif re.match(r"^(400|403|422|429)$", result.code):
            lines.append("   HTTP %s: %s" % (result.code, body))
            diag_problem("SPFBL refuses the queries of this server: " + diag_key_reason(body), lines)
        elif result.code == "000":
            lines.append("   no connection")
            if not DIAG_PROBLEMS:
                # Em manutenção programada, a falha é esperada e passa sozinha.
                if status == "maint":
                    diag_problem("SPFBL is under scheduled maintenance (https://status.spfbl.net).", lines)
                else:
                    diag_problem("The query with the access key does not reach SPFBL, although the tests above "
                                 "pass. Check the outgoing firewall for this process and try again.", lines)
        else:
            lines.append("   HTTP " + result.code)
            if not DIAG_PROBLEMS:
                if status == "maint":
                    diag_problem("SPFBL is under scheduled maintenance (https://status.spfbl.net).", lines)
                else:
                    diag_problem("SPFBL answers HTTP %s." % result.code, lines)

    lines.append("")
    if not DIAG_PROBLEMS:
        lines.append("No problem found in the connection of this server to SPFBL.")
        lines.append("If the failure goes on, send this output to %s." % DIAG_CONTACT)
        return 0, lines
    lines.append("Probable cause%s:" % ("s" if len(DIAG_PROBLEMS) > 1 else ""))
    for problem in DIAG_PROBLEMS:
        lines.append(" - " + problem)
    lines.append('After fixing it, run "spfbl diagnose" again. Questions: ' + DIAG_CONTACT)
    return 1, lines


def cmd_diagnose(args):
    """diagnose: /etc/hosts, cada DNS, resolução, HTTPS por IPv4 e IPv6,
    relógio, proxy e firewall e a consulta com a chave. Não muda nada.
    Códigos de saída: 0 nenhum problema; 1 há problema."""
    code, lines = diagnose()
    for line in lines:
        out(line)
    return code


def monitor_mail(subject, body):
    """Aviso local ao postmaster desta máquina, pelo MTA dela: chega mesmo
    quando o servidor não alcança nada lá fora."""
    sendmail = shutil.which("sendmail")
    if not sendmail:
        for path in ("/usr/sbin/sendmail", "/usr/lib/sendmail"):
            if os.path.exists(path):
                sendmail = path
                break
    if not sendmail:
        return False
    message = ("To: postmaster\nSubject: %s\nContent-Type: text/plain; charset=UTF-8\n"
               "Auto-Submitted: auto-generated\n\n%s" % (subject, body))
    try:
        process = subprocess.Popen([sendmail, "-t"], stdin=subprocess.PIPE)
        process.communicate(raw(message))
        return process.returncode == 0
    except Exception:
        return False


def cmd_monitor(args):
    """monitor: verificação de hora em hora (cron do Irondome), só com chave
    de acesso. Sem resposta do SPFBL e sem manutenção programada, espera a
    próxima hora para confirmar; confirmada, roda o diagnóstico e avisa o
    postmaster, no máximo uma vez por dia. Quando volta, avisa a volta.
    Códigos de saída: 0 consulta funcionando (ou sem chave, ou em
    manutenção); 1 sem conexão com o SPFBL."""
    if not CONFIG["SPFBL_KEY"]:
        return 0
    response = spfbl_query("VERSION")
    now = int(time.time())
    field = read_first(MONITOR_FILE).split()
    first = field[0] if len(field) > 0 else ""
    mailed = int(field[1]) if len(field) > 1 and field[1].isdigit() else 0
    if response.startswith("SPFBL-"):
        reset_timeout()
        if mailed > 0:
            monitor_mail("[SPFBL] %s is reaching SPFBL again" % LOCAL_HOSTNAME,
                         "This server (%s) is querying SPFBL again since %s.\n"
                         "The incoming messages are filtered by SPFBL again.\n\nSPFBL v%s\n"
                         % (LOCAL_HOSTNAME, time.strftime("%Y-%m-%d %H:%M %Z"), VERSION))
        try:
            os.remove(MONITOR_FILE)
        except OSError:
            pass
        return 0
    if is_maintenance():
        # Manutenção programada (status.spfbl.net): sem aviso.
        return 0
    if not first:
        # Primeira falha: confirma na próxima hora.
        write_state(MONITOR_FILE, "%d 0" % now)
        return 1
    if mailed == 0 or now - mailed >= 86400:
        report = "\n".join(diagnose()[1])
        since = first
        if first.isdigit():
            since = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(int(first)))
        monitor_mail("[SPFBL] %s cannot reach SPFBL" % LOCAL_HOSTNAME,
                     "This server (%s) cannot query SPFBL since %s.\n"
                     "Meanwhile, the incoming messages pass without the SPFBL filter.\n\n%s\n\n"
                     "This notice repeats once a day while the problem lasts.\n"
                     % (LOCAL_HOSTNAME, since, report))
        write_state(MONITOR_FILE, "%s %d" % (first, now))
    return 1


# ---------------------------------------------------------------------------
# Instalação no lugar do spfbl.sh.
# ---------------------------------------------------------------------------
def cmd_install(args):
    """install [destino]: instala este programa no lugar do spfbl.sh (padrão
    /usr/local/bin/spfbl). Antes, grava no spfbl.conf os ajustes feitos à
    mão no script antigo que diferem do padrão e ainda não estão lá
    (DEEP_ANALYSIS, QUERY_TIMEOUT, o canal por ncat etc.), para valerem
    nas atualizações futuras; e guarda o script antigo em
    /usr/local/bin/spfbl.sh, que continua atendendo os comandos de
    administração não migrados. Roda como root."""
    target = args[1] if len(args) > 1 else INSTALL_TARGET
    me = os.path.realpath(sys.argv[0])
    if os.path.realpath(target) == me:
        out("Already installed at %s." % target)
        return 0
    old = ""
    try:
        with open(target, "r", errors="replace") as stream:
            old = stream.read()
    except (IOError, OSError):
        pass
    is_bash = old.startswith("#!") and "bash" in old.split("\n", 1)[0]
    if is_bash:
        found = {}
        head_text = "\n".join(old.split("\n")[:200])
        for name in ("DEEP_ANALYSIS", "QUERY_TIMEOUT", "CONNECT_TIMEOUT", "MAX_TIMEOUT", "IP_SERVIDOR",
                     "PORTA_SERVIDOR", "IP_ADMIN", "PORTA_ADMIN", "SECURED", "URL_SERVIDOR"):
            match = re.search(r'^%s="?([^"\n]*)"?\s*$' % name, head_text, re.M)
            if match and re.match(CONFIG_RULES[name], match.group(1)):
                found[name] = match.group(1)
        # O QUERY_TIMEOUT acima de 55 segundos era o padrão dos scripts até a
        # 3.18 (100), não um ajuste: passa do alarme de 60 segundos do ${run}
        # do Exim e não é levado para o spfbl.conf.
        if found.get("QUERY_TIMEOUT", "").isdigit() and int(found["QUERY_TIMEOUT"]) > 55:
            del found["QUERY_TIMEOUT"]
        if re.search(r'^COMMAND="\$NCAT ', old, re.M):
            found["QUERY_CHANNEL"] = "tcp"
        defaults = dict(DEFAULTS)
        present = set()
        try:
            with open(SPFBL_CONF, "r", errors="replace") as stream:
                for line in stream:
                    if "=" in line:
                        present.add(line.split("=", 1)[0])
        except (IOError, OSError):
            pass
        added = []
        for name in sorted(found):
            if found[name] != defaults.get(name) and name not in present:
                added.append("%s=%s" % (name, found[name]))
        if added:
            try:
                folder = os.path.dirname(SPFBL_CONF)
                if not os.path.isdir(folder):
                    os.makedirs(folder, 0o755)
                existed = os.path.exists(SPFBL_CONF)
                with open(SPFBL_CONF, "a") as stream:
                    if not existed:
                        stream.write("# SPFBL client configuration, read by /usr/local/bin/spfbl.\n")
                    for line in added:
                        stream.write(line + "\n")
                if not existed:
                    os.chmod(SPFBL_CONF, 0o644)
                out("Kept in %s: %s" % (SPFBL_CONF, ", ".join(added)))
            except (IOError, OSError) as ex:
                out("Could not write %s: %s" % (SPFBL_CONF, ex))
                return 1
        try:
            shutil.copy2(target, LEGACY_SCRIPT)
            out("Previous script saved as %s (administration commands still go to it)." % LEGACY_SCRIPT)
        except (IOError, OSError) as ex:
            out("Could not save the previous script as %s: %s" % (LEGACY_SCRIPT, ex))
            return 1
    # O temporário tem nome único (4.2): com <destino>.new, a instalação
    # chamada a partir de um arquivo com esse mesmo nome copiava o arquivo
    # sobre ele mesmo e falhava. Fica no diretório do destino para o
    # os.rename ser no mesmo sistema de arquivos, e portanto atômico.
    temporary = None
    try:
        handle, temporary = tempfile.mkstemp(
            dir=os.path.dirname(target) or ".", prefix=".spfbl-install-")
        os.close(handle)
        shutil.copyfile(me, temporary)
        os.chmod(temporary, 0o755)
        os.rename(temporary, target)
    except (IOError, OSError) as ex:
        if temporary:
            try:
                os.remove(temporary)
            except OSError:
                pass
        out("Could not install at %s: %s" % (target, ex))
        return 1
    out("spfbl.py v%s installed at %s." % (VERSION, target))
    return 0


COMMANDS = {
    "query": cmd_query,
    "header": cmd_header,
    "malware": cmd_malware,
    "malware2": cmd_malware,
    "scan": cmd_scan,
    "holding": cmd_holding,
    "version": cmd_version,
    "diagnose": cmd_diagnose,
    "monitor": cmd_monitor,
    "firewall": cmd_firewall,
    "install": cmd_install,
}
DEFAULTS = dict(CONFIG)


def main():
    os.environ["PATH"] = "/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin"
    args = sys.argv[1:]
    load_config()
    if not os.path.isfile(TIMEOUT_FILE):
        try:
            open(TIMEOUT_FILE, "a").close()
            os.chmod(TIMEOUT_FILE, 0o777)
        except (IOError, OSError):
            pass
    handler = COMMANDS.get(args[0]) if args else None
    if handler is None:
        # Comando de administração não migrado: vai para o script antigo,
        # se ele foi guardado na instalação.
        if args and os.access(LEGACY_SCRIPT, os.X_OK) and os.path.realpath(LEGACY_SCRIPT) != os.path.realpath(
                sys.argv[0]):
            sys.stdout.flush()
            os.execv(LEGACY_SCRIPT, [LEGACY_SCRIPT] + args)
        banner()
        out("Commands: query, header, malware, malware2, scan, holding, version, diagnose, monitor, firewall, "
            "install.")
        if args:
            out("The command '%s' is not part of this client; the SPFBL administration commands need the "
                "spfbl.sh script." % args[0])
        return 1
    return handler(args)


def crash_exit(error):
    """Falha inesperada (18/12): o Python sairia com o código 1, e 1 é
    BLOCKED no header e no scan e NEUTRAL no query; em 18/12 isso rejeitou
    mensagens legítimas no mx-br. Um defeito deste script nunca pode virar
    bloqueio: query, header e scan saem com 0 (a mensagem segue sem esse
    filtro), malware e malware2 com 3 (erro no envio) e os demais com 1. O
    erro vai para o syslog, com o comando e sem os parâmetros."""
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        import syslog
        syslog.openlog("spfbl")
        syslog.syslog(syslog.LOG_ERR, "unexpected error in '%s': %s: %s" % (
            command, type(error).__name__, str(error)[:300].encode("ascii", "replace").decode("ascii")))
    except Exception:
        pass
    if command in ("query", "header", "scan"):
        return 0
    elif command in ("malware", "malware2"):
        return 3
    return 1


if __name__ == "__main__":
    try:
        code = main()
    except KeyboardInterrupt:
        code = 130
    except SystemExit:
        raise
    except BaseException as error:
        code = crash_exit(error)
    sys.exit(code)
