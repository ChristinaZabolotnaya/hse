"""Связать сбор данных, анализ угроз, реакцию и сохранение результатов.

Это точка входа проекта: запустите python monitor.py --mode demo.
Функции других модулей вызываются отсюда в нужном порядке.
"""

import argparse
import ipaddress
import json
import logging
import math
import os
import smtplib
import ssl
from email.message import EmailMessage
from datetime import datetime, timezone
from pathlib import Path

from analysis import aggregate_events, assess_threats
from reporting import LEVELS, save_charts, save_reports
from sources import fetch_virustotal, load_demo_reputation, load_suricata


# Каждый модуль получает собственное имя в системе журналирования.
LOGGER = logging.getLogger(__name__)
# Путь к проекту не зависит от того, из какой папки запущен терминал.
PROJECT_DIR = Path(__file__).resolve().parent


def parse_arguments():
    """Вернуть парсер и параметры, переданные в командной строке.

    Неуказанные параметры получают None и не заменяют настройки JSON.
    Сам parser возвращается для понятного сообщения об ошибке настроек.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Путь к config.json")
    parser.add_argument("--mode", choices=("demo", "live"))
    parser.add_argument("--logs", type=Path, help="Путь к Suricata EVE JSONL")
    parser.add_argument("--output", type=Path, help="Каталог результатов")
    parser.add_argument("--format", choices=("json", "csv", "both"))
    parser.add_argument("--dns-threshold", type=int,
                        help="DNS-запросов в окне")
    parser.add_argument("--dns-window", type=int, help="Размер окна, секунд")
    parser.add_argument("--vt-threshold", type=int, help="Порог детектов VT")
    # append позволяет указать --ip несколько раз и собрать список.
    parser.add_argument("--ip", action="append", help="Дополнительный IP")
    return parser, parser.parse_args()


def load_config(args):
    """Загрузить и проверить настройки, вернуть словарь config.

    Приоритет: параметры CLI выше JSON; VT_API_KEY выше ключа из JSON.
    Отсутствие личного файла допускается только при стандартном выборе.
    Явно заданный ошибочный --config не заменяется примером молча.
    """
    path = args.config or PROJECT_DIR / "config.json"
    if args.config is None and not path.exists():
        path = PROJECT_DIR / "config.example.json"
    with path.open(encoding="utf-8") as file:
        config = json.load(file)
    if not isinstance(config, dict):
        raise ValueError("Настройки должны быть JSON-объектом.")
    # Меняем только явно переданные параметры. None означает «не задан».
    overrides = {
        "mode": args.mode, "report_format": args.format,
        "dns_threshold": args.dns_threshold,
        "dns_window_seconds": args.dns_window,
        "vt_malicious_threshold": args.vt_threshold,
    }
    config.update({key: value for key, value in overrides.items()
                   if value is not None})
    # Пути из JSON отсчитываются от его папки; пути CLI — от терминала.
    for key in ("log_path", "demo_reputation_path", "output_dir"):
        config[key] = str((path.resolve().parent / config[key]).resolve())
    if args.logs is not None:
        config["log_path"] = str(args.logs.resolve())
    if args.output is not None:
        config["output_dir"] = str(args.output.resolve())
    if config["mode"] not in ("demo", "live"):
        raise ValueError("mode: допустимы только demo или live.")
    if config["report_format"] not in ("json", "csv", "both"):
        raise ValueError("report_format: допустимы json, csv или both.")
    # bool — подтип int, поэтому True/False исключаем отдельно.
    for key in ("dns_threshold", "dns_window_seconds", "event_reference_count",
                "vt_malicious_threshold", "vt_reference_count",
                "max_api_requests"):
        value = config[key]
        if (isinstance(value, bool) or not isinstance(value, int)
                or value <= 0):
            message = "{}: требуется целое число больше нуля."
            raise ValueError(message.format(key))
    for key in ("api_timeout_seconds", "api_interval_seconds",
                "risk_medium", "risk_high", "risk_critical"):
        value = config[key]
        # NaN и бесконечность нельзя использовать как пороги или паузы.
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0):
            message = "{}: требуется неотрицательное число."
            raise ValueError(message.format(key))
    if config["api_timeout_seconds"] == 0:
        raise ValueError("Время ожидания API должно быть больше нуля.")
    # Порядок границ обеспечивает однозначное определение уровня риска.
    if not (0 < config["risk_medium"] < config["risk_high"]
            < config["risk_critical"] <= 100):
        raise ValueError("Границы риска: 0 < medium < high < critical <= 100.")
    if (not isinstance(config["extra_ips"], list)
            or not all(isinstance(ip, str) for ip in config["extra_ips"])):
        raise ValueError("extra_ips: требуется список строк с IP-адресами.")
    if not isinstance(config["vt_api_key"], str):
        raise ValueError("vt_api_key должен быть строкой.")
    # Нормализация сводит разные записи одного IPv6 к одной строке.
    config["extra_ips"] += args.ip or []
    config["extra_ips"] = [str(ipaddress.ip_address(ip))
                           for ip in config["extra_ips"]]
    # Ключ остаётся в config, но весь config в отчёт не передаётся.
    config["vt_api_key"] = os.getenv("VT_API_KEY") or config["vt_api_key"]
    return config


def setup_logging(output_dir):
    """Журнал сохраняется в файл; сообщения также видны в консоли."""
    # FileHandler пишет в файл, StreamHandler — в поток консоли.
    # force заменяет старые обработчики при повторном запуске в сессии.
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(output_dir / "monitor.log",
                                      encoding="utf-8"),
                  logging.StreamHandler()],
        force=True,
    )


def react_to_threats(threats):
    """Выполнить действия из actions: журнал и сообщения в консоли.

    Правила выбора действий уже применены в assess_threats().
    Уведомления выводятся в консоль; блокировка только имитируется.
    """
    for threat in threats:
        LOGGER.info("IP %s: риск %.1f, уровень %s, данные VT %s",
                    threat["ip"], threat["risk_score"], threat["risk_level"],
                    threat["vt_status"])
        if "review" in threat["actions"]:
            LOGGER.info("[ПРОВЕРКА] Рекомендуется изучить события %s",
                        threat["ip"])
        # Отдельные if нужны, чтобы у critical выполнились оба действия.
        if "notify" in threat["actions"]:
            LOGGER.warning("[УВЕДОМЛЕНИЕ В КОНСОЛИ] Подозрительный IP: %s",
                           threat["ip"])
        if "simulate_block" in threat["actions"]:
            LOGGER.warning("[ИМИТАЦИЯ БЛОКИРОВКИ] IP %s; сеть не изменена",
                           threat["ip"])


def send_email(threats):
    """Одно письмо за запуск при явно заданных параметрах SMTP."""
    if not threats or not os.getenv("SMTP_HOST"):
        return "disabled" if threats else "no_threats"
    try:
        user = os.environ["SMTP_USER"]
        message = EmailMessage()
        message["From"] = user
        message["To"] = os.environ["ALERT_TO"]
        message["Subject"] = "Мониторинг угроз"
        message.set_content("\n".join(
            "{} — {} ({} баллов)".format(
                item["ip"], item["risk_level"], item["risk_score"])
            for item in threats
        ))
        with smtplib.SMTP_SSL(os.environ["SMTP_HOST"], 465, timeout=10,
                              context=ssl.create_default_context()) as server:
            server.login(user, os.environ["SMTP_PASSWORD"])
            server.send_message(message)
        return "sent"
    except (OSError, KeyError, ValueError, smtplib.SMTPException) as error:
        LOGGER.warning("Ошибка отправки письма (%s)", type(error).__name__)
        return "error"


def run(config):
    """Выполнить четыре этапа и вернуть словарь для JSON-отчёта.

    Каждый источник возвращает и данные, и статус их получения.
    Ошибки отдельных источников не мешают анализу доступной части.
    """
    if config["mode"] == "demo":
        LOGGER.warning("ДЕМО: учебные логи и ответы VT; запросов к API нет.")

    # Этап 1. Собираем события и проверяем те же IP во втором источнике.
    events, log_status = load_suricata(config["log_path"])
    demo_log = PROJECT_DIR / "data" / "suricata_demo.jsonl"
    # Метка узнаёт пример по пути; подлинность содержимого не проверяет.
    log_status["synthetic_example"] = (
        Path(config["log_path"]) in (demo_log, demo_log.with_name("live_example.jsonl"))
    )
    aggregates = aggregate_events(events, config["dns_window_seconds"])
    # dict.fromkeys удаляет повторы IP и сохраняет порядок адресов.
    ips = list(dict.fromkeys([row["ip"] for row in aggregates]
                             + config["extra_ips"]))
    if config["mode"] == "demo":
        reputation, api_status = load_demo_reputation(
            config["demo_reputation_path"], ips
        )
    else:
        reputation, api_status = fetch_virustotal(
            ips, config["vt_api_key"], config
        )
    # Статусы сохраняем для всех IP, даже не попавших в список угроз.
    api_status["ip_statuses"] = {
        ip: row["status"] for ip, row in reputation.items()
    }
    # Пути к встроенным примерам в отчёте остаются переносимыми.
    for source_status in (log_status, api_status):
        if "path" in source_status:
            try:
                source_status["path"] = str(
                    Path(source_status["path"]).relative_to(PROJECT_DIR)
                )
            except ValueError:
                # Для файла вне проекта оставляем исходный полный путь.
                pass

    # Этап 2. Сопоставляем источники по IP и считаем риск.
    threats = assess_threats(aggregates, reputation, config)
    # Этап 3. Используем рассчитанный уровень для выбора реакции.
    react_to_threats(threats)
    # Отбираем безопасные поля настроек: API-ключ сюда не включается.
    email_status = "disabled"
    if config.get("email_enabled") is True:
        email_status = send_email(threats)
    if not api_status["successful_requests"] and config["mode"] == "live":
        LOGGER.warning("Нет успешных ответов VT. Проверьте ключ и публичные IP.")
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": config["mode"],
        "data_notice": ("Синтетические учебные данные, не ответы живого API."
                        if config["mode"] == "demo" else
                        "Режим реального API; доступность указана в sources."),
        "sources": {"suricata": log_status, "virustotal": api_status},
        "thresholds": {key: config[key] for key in (
            "dns_threshold", "dns_window_seconds", "event_reference_count",
            "vt_malicious_threshold", "vt_reference_count", "risk_medium",
            "risk_high", "risk_critical")},
        "summary": {
            "email_status": email_status,
            "ips_analyzed": len(ips), "threat_count": len(threats),
            "risk_levels": {level: sum(t["risk_level"] == level
                                       for t in threats)
                            for level in LEVELS},
            # Режим live ещё не доказывает успех настоящего API-запроса.
            "correlated_live_ips": sum(
                reputation.get(row["ip"], {}).get("status") == "ok"
                for row in aggregates
            ),
            "live_api_verified": api_status["successful_requests"] > 0,
        },
        "threats": threats,
    }

    # Этап 4. Отчёт и графики создаются также при пустом результате.
    save_reports(report, config["output_dir"], config["report_format"])
    save_charts(threats, config["output_dir"], config["mode"],
                log_status["synthetic_example"])
    LOGGER.info("Обработано IP: %s; найдено угроз: %s; результаты: %s",
                len(ips), len(threats), config["output_dir"])
    return report


def main():
    """Подготовить запуск и вернуть код завершения для терминала."""
    parser, args = parse_arguments()
    try:
        config = load_config(args)
    except (OSError, ValueError, TypeError, KeyError) as error:
        # argparse печатает причину и завершает запуск с кодом 2.
        parser.error("Ошибка настроек: {}".format(error))
    try:
        output_dir = Path(config["output_dir"])
        output_dir.mkdir(parents=True, exist_ok=True)
        setup_logging(output_dir)
        run(config)
    except OSError as error:
        logging.error("Не удалось записать результаты: %s", error)
        return 1
    # 0 означает завершённый процесс; полнота источников указана в JSON.
    return 0


if __name__ == "__main__":
    # При import monitor запуск не начинается; при прямом запуске — да.
    raise SystemExit(main())
