"""
LAN-оповещение: сообщение на весь экран на других ПК локальной сети.

На каждом ПК, который должен получать оповещения (приёмник):
    python lan_alert.py listen
У вас (отправитель):
    python lan_alert.py send "Текст сообщения" --title "ВНИМАНИЕ" --level alarm

Уровни: alarm (красный + сирена), warning (оранжевый), info (синий).
Общий ключ: python lan_alert.py genkey   (создаст alert_secret.txt, скопируйте файл на все ПК).
Без верного ключа сообщения не принимаются, поэтому подделать оповещение со стороны нельзя.

Работает на Python 3.8+, дополнительные библиотеки не нужны (tkinter входит в Python для Windows).
"""
import argparse
import hashlib
import hmac
import json
import os
import queue
import secrets
import socket
import sys
import threading
import time
import uuid

PORT = 47800                      # UDP-порт; должен быть открыт во входящих правилах брандмауэра
MAGIC = b"LANALERT1"
MAX_AGE = 120                     # сообщения старше 120 сек игнорируются (защита от повтора)
KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "alert_secret.txt")
REPEAT = 3                        # сколько раз отправить пакет (UDP может потеряться)

LEVELS = {                        # цвет фона, цвет текста, сирена
    "alarm": ("#b00020", "#ffffff", True),
    "warning": ("#e65100", "#ffffff", False),
    "info": ("#0d47a1", "#ffffff", False),
}


# ---------------- ключ и формат пакета ----------------
def load_key():
    key = os.environ.get("LAN_ALERT_KEY", "").strip()
    if not key and os.path.exists(KEY_FILE):
        with open(KEY_FILE, encoding="utf-8") as f:
            key = f.read().strip()
    if not key:
        raise SystemExit("Нет ключа. Выполните: python lan_alert.py genkey  и скопируйте alert_secret.txt на все ПК.")
    return key.encode("utf-8")


def pack(key, title, text, level):
    payload = json.dumps({"id": uuid.uuid4().hex, "ts": int(time.time()), "title": title,
                          "text": text, "level": level}, ensure_ascii=True).encode("ascii")
    mac = hmac.new(key, MAGIC + b"\n" + payload, hashlib.sha256).hexdigest().encode("ascii")
    return MAGIC + b"\n" + payload + b"\n" + mac


def unpack(key, data, now=None):
    """Возвращает dict сообщения или None, если подпись неверна или пакет устарел/чужой."""
    parts = data.split(b"\n")
    if len(parts) != 3 or parts[0] != MAGIC:
        return None
    expected = hmac.new(key, MAGIC + b"\n" + parts[1], hashlib.sha256).hexdigest().encode("ascii")
    if not hmac.compare_digest(expected, parts[2]):
        return None
    try:
        msg = json.loads(parts[1].decode("ascii"))
    except ValueError:
        return None
    if abs((now or time.time()) - msg.get("ts", 0)) > MAX_AGE:
        return None
    return msg


# ---------------- отправка ----------------
def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))     # пакет не отправляется, нужен только выбор интерфейса
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def targets(extra_nets, hosts_file, hosts):
    out = ["255.255.255.255"]
    ip = local_ip()
    if not ip.startswith("127."):
        out.append(ip.rsplit(".", 1)[0] + ".255")      # широковещание своей подсети (/24)
    out += list(extra_nets or [])
    out += list(hosts or [])
    if hosts_file and os.path.exists(hosts_file):
        with open(hosts_file, encoding="utf-8") as f:
            out += [x.strip() for x in f if x.strip() and not x.startswith("#")]
    return list(dict.fromkeys(out))


def send(args):
    key = load_key()
    packet = pack(key, args.title, args.text, args.level)
    addrs = ["127.0.0.1"] if args.local else targets(args.net, args.hosts_file, args.host)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    for i in range(REPEAT):
        for a in addrs:
            try:
                sock.sendto(packet, (a, args.port))
            except OSError as e:
                if i == 0:
                    print(f"  ! {a}: {e}")
        time.sleep(0.3)
    print(f"Отправлено ({args.level}): {args.title!r} -> {', '.join(addrs)}:{args.port}")


# ---------------- приёмник ----------------
def listener(key, port, q):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    seen = {}
    while True:
        data, addr = sock.recvfrom(8192)
        msg = unpack(key, data)
        if not msg:
            continue
        now = time.time()
        seen = {k: t for k, t in seen.items() if now - t < MAX_AGE * 2}
        if msg["id"] in seen:                   # повторные копии того же сообщения
            continue
        seen[msg["id"]] = now
        msg["from"] = addr[0]
        q.put(msg)


def run_gui(q):
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    open_windows = []

    def show(msg):
        bg, fg, siren = LEVELS.get(msg.get("level"), LEVELS["info"])
        win = tk.Toplevel(root)
        win.configure(bg=bg)
        win.attributes("-fullscreen", True)
        win.attributes("-topmost", True)
        stop = threading.Event()

        def close(_e=None):
            stop.set()
            win.destroy()
            if win in open_windows:
                open_windows.remove(win)

        tk.Label(win, text=msg.get("title", "ВНИМАНИЕ"), bg=bg, fg=fg,
                 font=("Segoe UI", 64, "bold")).pack(pady=(80, 20))
        tk.Label(win, text=msg.get("text", ""), bg=bg, fg=fg, font=("Segoe UI", 36),
                 wraplength=win.winfo_screenwidth() - 200, justify="center").pack(expand=True)
        tk.Label(win, text=time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(msg["ts"])) + f"   от {msg['from']}",
                 bg=bg, fg=fg, font=("Segoe UI", 16)).pack()
        tk.Button(win, text="Принято (Esc)", font=("Segoe UI", 24, "bold"), command=close,
                  padx=40, pady=10).pack(pady=50)
        win.bind("<Escape>", close)

        def keep_on_top():
            if not stop.is_set():
                win.lift()
                win.attributes("-topmost", True)
                win.after(1000, keep_on_top)
        keep_on_top()
        win.focus_force()
        open_windows.append(win)

        if siren:
            def beep():
                try:
                    import winsound
                except ImportError:
                    return
                while not stop.is_set():
                    winsound.Beep(1000, 400)
                    winsound.Beep(700, 400)
            threading.Thread(target=beep, daemon=True).start()

    def poll():
        try:
            while True:
                show(q.get_nowait())
        except queue.Empty:
            pass
        root.after(200, poll)

    poll()
    root.mainloop()


def listen(args):
    key = load_key()
    q = queue.Queue()
    threading.Thread(target=listener, args=(key, args.port, q), daemon=True).start()
    print(f"Приёмник запущен, UDP-порт {args.port}. Остановить: Ctrl+C")
    run_gui(q)


# ---------------- ключ, самопроверка ----------------
def genkey(_args):
    if os.path.exists(KEY_FILE):
        raise SystemExit(f"Файл {KEY_FILE} уже есть. Удалите его, если нужен новый ключ.")
    with open(KEY_FILE, "w", encoding="utf-8") as f:
        f.write(secrets.token_hex(32))
    print(f"Ключ создан: {KEY_FILE}\nСкопируйте этот файл рядом со скриптом на все ПК-приёмники. Никому его не передавайте.")


def selftest(_args):
    key = b"k" * 32
    p = pack(key, "T", "текст", "alarm")
    assert unpack(key, p)["text"] == "текст"
    assert unpack(b"x" * 32, p) is None, "чужой ключ принят"
    bad = p.replace(b'"alarm"', b'"info"')
    assert unpack(key, bad) is None, "изменённый пакет принят"
    assert unpack(key, p, now=time.time() + MAX_AGE + 5) is None, "устаревший пакет принят"
    assert unpack(key, b"garbage") is None
    q = queue.Queue()
    port = 47811
    threading.Thread(target=listener, args=(key, port, q), daemon=True).start()
    time.sleep(0.3)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(3):
        s.sendto(p, ("127.0.0.1", port))          # три копии -> одно сообщение
    s.sendto(pack(b"x" * 32, "T", "чужое", "alarm"), ("127.0.0.1", port))
    time.sleep(0.5)
    got = []
    while not q.empty():
        got.append(q.get())
    assert len(got) == 1 and got[0]["title"] == "T", got
    print("Самопроверка пройдена: подпись, подмена, устаревание, дубли.")


def main():
    ap = argparse.ArgumentParser(description="LAN-оповещение на весь экран")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send", help="отправить оповещение")
    s.add_argument("text")
    s.add_argument("--title", default="ВНИМАНИЕ")
    s.add_argument("--level", choices=list(LEVELS), default="alarm")
    s.add_argument("--port", type=int, default=PORT)
    s.add_argument("--net", action="append", help="широковещательный адрес другой подсети, например 192.168.1.255")
    s.add_argument("--host", action="append", help="конкретный IP получателя (можно несколько раз)")
    s.add_argument("--hosts-file", help="файл со списком IP (по одному в строке)")
    s.add_argument("--local", action="store_true", help="отправить только на этот ПК (проверка)")
    s.set_defaults(func=send)
    l = sub.add_parser("listen", help="принимать оповещения на этом ПК")
    l.add_argument("--port", type=int, default=PORT)
    l.set_defaults(func=listen)
    sub.add_parser("genkey", help="создать общий ключ").set_defaults(func=genkey)
    sub.add_parser("selftest", help="проверка без экрана").set_defaults(func=selftest)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()