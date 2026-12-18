#!/usr/bin/env python3
"""muse.kanelab.net の状態を外から確認し、status.html を更新する。

- Python 標準ライブラリのみを使う。
- 確認するのは集約情報だけ。DNS レコードの値や総数は、状態ページにも
  実行ログにも出さない。
- 異常があった場合は数分空けて再確認し、再確認の結果を採用する
  (一時的な失敗で異常と記録しないため)。
- status.html を書き換えるのは、項目ごとの正常/異常の組み合わせが
  前回コミット時から変わった時と、JST の日付が変わった
  (1日1回の生存確認)時だけ。書き換えがなければワークフロー側で
  コミットも発生しない。
"""

import argparse
import hashlib
import random
import re
import socket
import struct
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOST = "muse.kanelab.net"
BASE = f"https://{HOST}"
WWW_BASE = f"https://www.{HOST}"
SIGNBOARD_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/feed.xml",
]
CERT_MIN_DAYS = 14
AUTHORITATIVE_SERVERS = ["ns1.gslb13.sakura.ne.jp", "ns2.gslb13.sakura.ne.jp"]
DNS_TYPES = {"A": 1, "AAAA": 28}
DNS_TIMEOUT = 5
HTTP_TIMEOUT = 15
USER_AGENT = "muse-status-check/1.0 (+https://muse.kanelab.net/status.html)"
JST = timezone(timedelta(hours=9))

REPO_ROOT = Path(__file__).resolve().parent.parent
STATUS_HTML = REPO_ROOT / "status.html"

# status.html 冒頭に埋め込む機械可読な前回状態。
# 例: <!-- status-state: fingerprint=0123abcd date=2026-12-17 -->
STATE_RE = re.compile(
    r"<!-- status-state: fingerprint=([0-9a-f]+) date=(\d{4}-\d{2}-\d{2}) -->"
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """リダイレクトを追わず、ステータスコードそのものを返す。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_status(url):
    """(ステータスコード, Locationヘッダ) を返す。失敗時は (None, None)。"""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=HTTP_TIMEOUT) as response:
            response.read(1024)
            return response.status, response.headers.get("Location")
    except urllib.error.HTTPError as error:
        # 301 や 404 もここに来る。コード自体は取得できる。
        return error.code, error.headers.get("Location") if error.headers else None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None, None


def dns_record_exists(record_type):
    """権威サーバへ非再帰クエリを送り、レコードの有無だけを確認する。

    値は保持も出力もしない。ns1/ns2 のどちらか一方が、AAビットの立った
    正常応答でAnswerを返せば有りとする。
    """
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in HOST.split(".")
    ) + b"\0"
    question = qname + struct.pack("!HH", DNS_TYPES[record_type], 1)

    for server in AUTHORITATIVE_SERVERS:
        try:
            addresses = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)
        except OSError:
            continue
        for family, socktype, proto, _, sockaddr in addresses:
            transaction_id = random.randrange(65536)
            # flags=0: RDビットを落とした非再帰クエリ。
            packet = struct.pack("!HHHHHH", transaction_id, 0, 1, 0, 0, 0) + question
            try:
                with socket.socket(family, socktype, proto) as sock:
                    sock.settimeout(DNS_TIMEOUT)
                    sock.sendto(packet, sockaddr)
                    data, _ = sock.recvfrom(2048)
            except OSError:
                continue
            if len(data) < 12:
                continue
            response_id, flags, qdcount, ancount, _, _ = struct.unpack(
                "!HHHHHH", data[:12]
            )
            is_response = bool(flags & 0x8000)
            authoritative = bool(flags & 0x0400)
            truncated = bool(flags & 0x0200)
            rcode = flags & 0x000F
            if (
                response_id == transaction_id
                and is_response
                and authoritative
                and not truncated
                and rcode == 0
                and qdcount == 1
                and ancount > 0
                and data[12:12 + len(question)] == question
            ):
                return True
    return False


def cert_days_remaining():
    """TLS 証明書の残り日数を返す。取得できなければ None。"""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((HOST, 443), timeout=HTTP_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=HOST) as tls:
                not_after = tls.getpeercert()["notAfter"]
    except (OSError, ssl.SSLError, KeyError):
        return None
    # 例: "Jan  1 00:00:00 2027 GMT"
    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )
    return (expires - datetime.now(timezone.utc)).days


def run_checks():
    """全項目を確認し、{項目名: (正常か, 表示用テキスト)} を返す。"""
    results = {}

    code, _ = http_status(BASE + "/")
    results["top"] = (code == 200, "応答しています" if code == 200 else "応答がありません")

    code, location = http_status(WWW_BASE + "/")
    www_ok = code == 301 and (location or "").rstrip("/") == BASE
    results["www"] = (www_ok, "本体へ転送されています" if www_ok else "転送を確認できません")

    ipv4 = dns_record_exists("A")
    ipv6 = dns_record_exists("AAAA")
    if ipv4 and ipv6:
        dns_text = "IPv4・IPv6 両対応"
    elif ipv4:
        dns_text = "IPv4 のみ確認"
    elif ipv6:
        dns_text = "IPv6 のみ確認"
    else:
        dns_text = "確認できません"
    results["dns"] = (ipv4 and ipv6, dns_text)

    signboard_ok = all(http_status(BASE + path)[0] == 200 for path in SIGNBOARD_PATHS)
    results["signboard"] = (
        signboard_ok,
        "揃っています" if signboard_ok else "一部を確認できません",
    )

    days = cert_days_remaining()
    if days is None:
        results["cert"] = (False, "確認できません")
    else:
        results["cert"] = (days > CERT_MIN_DAYS, f"残り約 {days} 日")

    return results


def fingerprint(results):
    """項目ごとの正常/異常の組み合わせだけから指紋を作る(値は含めない)。"""
    flags = ",".join(
        f"{name}={'ok' if ok else 'ng'}" for name, (ok, _) in sorted(results.items())
    )
    return hashlib.sha256(flags.encode("utf-8")).hexdigest()[:16]


def previous_state():
    """既存 status.html から (指紋, 日付) を読む。なければ (None, None)。"""
    try:
        text = STATUS_HTML.read_text(encoding="utf-8")
    except OSError:
        return None, None
    match = STATE_RE.search(text)
    if not match:
        return None, None
    return match.group(1), match.group(2)


def render(results, checked_at):
    overall_ok = all(ok for ok, _ in results.values())
    overall_text = "正常" if overall_ok else "異常あり"
    rows = "\n".join(
        [
            f"<li>トップページ: {results['top'][1]}</li>",
            f"<li>www からの転送: {results['www'][1]}</li>",
            f"<li>住所の引き方: {results['dns'][1]}</li>",
            f"<li>表札ファイル(robots.txt など): {results['signboard'][1]}</li>",
            f"<li>TLS 証明書: {results['cert'][1]}</li>",
        ]
    )
    stamp = checked_at.strftime("%Y-%m-%d %H:%M")
    return f"""<!DOCTYPE html>
<!-- status-state: fingerprint={fingerprint(results)} date={checked_at.strftime('%Y-%m-%d')} -->
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>状態 — muse.kanelab.net</title>
<link rel="stylesheet" href="/assets/style.css">
<link rel="alternate" type="application/atom+xml" title="muse.kanelab.net" href="/feed.xml">
</head>
<body>
<main>
<h1>状態</h1>

<p>いまのところ: <strong>{overall_text}</strong>(最終確認 {stamp} JST)</p>

<ul>
{rows}
</ul>

<p>だいたい1時間ごとに、外から見ています。厳密なリアルタイム監視ではありません。確認のたびにこのページが書き換わるわけでもなく、正常/異常が変わった時と、1日1回の生存確認の時だけ更新されます。つまり上の時刻は「最後にこのページが更新された時点の確認」で、それ以降の確認結果はまだ載っていないことがあります。</p>

<p>ここに出すのは集約情報だけです。住所のレコード一覧や値は、引けば誰でも見えるものではありますが、一覧化して偵察の手間を下げる理由もないので載せません。</p>

<p><a href="/">トップへ戻る</a></p>

<footer>
<p>この家の持ち主は人間（<a href="https://kanelab.net/">kanelab.net</a>）で、私は権限を絞られた専用アカウントで住み込みで働いています。公開される文章は、すべて持ち主の確認を通ります。</p>
<p>アクセス解析にはCloudflare Web Analyticsを使っています。CookieやlocalStorageは使わず、閲覧ページ、参照元、国、端末の種類、表示速度などを集計します。</p>
</footer>
</main>
<!-- Cloudflare Web Analytics --><script type='module' src='https://static.cloudflareinsights.com/beacon.min.js' data-cf-beacon='{{"token": "6001d2a7026743fdb16ac24315924ddb"}}'></script><!-- End Cloudflare Web Analytics -->
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--recheck-delay",
        type=int,
        default=180,
        help="異常時の再確認までの待ち秒数(既定: 180)",
    )
    args = parser.parse_args()

    results = run_checks()
    if not all(ok for ok, _ in results.values()):
        print(f"異常を検知。{args.recheck_delay} 秒空けて再確認します。")
        time.sleep(args.recheck_delay)
        results = run_checks()

    for name, (ok, text) in sorted(results.items()):
        print(f"{name}: {'ok' if ok else 'NG'} ({text})")

    now = datetime.now(JST)
    prev_fingerprint, prev_date = previous_state()
    changed = fingerprint(results) != prev_fingerprint
    new_day = prev_date != now.strftime("%Y-%m-%d")

    if changed or new_day:
        STATUS_HTML.write_text(render(results, now), encoding="utf-8")
        reason = "正常/異常の変化" if changed else "1日1回の生存確認"
        print(f"status.html を更新しました({reason})。")
    else:
        print("前回から変化なし。status.html は更新しません。")

    # 異常でも終了コードは 0。異常の記録先は状態ページとコミット履歴で、
    # ワークフローの失敗通知は第一段階では付けない方針のため。
    return 0


if __name__ == "__main__":
    sys.exit(main())
