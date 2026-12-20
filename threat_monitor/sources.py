"""Чтение Suricata EVE и получение репутации IP из VirusTotal."""

import ipaddress
import json
import logging
import time
from datetime import datetime, timezone

import pandas as pd
import requests


LOGGER = logging.getLogger(__name__)
# Фиксированный HTTPS-адрес API; ключ передаётся отдельно в заголовке.
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses"


def _parse_event(record):
    """Преобразовать JSON-объект EVE в запись для дальнейшего анализа.

    Вернуть словарь с временем UTC, IP, типом события и severity.
    None означает нерелевантное событие, ValueError — неверные данные.
    """
    if not isinstance(record, dict):
        raise ValueError("Ожидался JSON-объект")
    event_type = record.get("event_type")
    # Остальные типы EVE не нужны для выбранных правил обнаружения.
    if event_type not in ("alert", "dns"):
        return None
    details = record.get(event_type)
    if not isinstance(details, dict):
        raise ValueError("Нет объекта alert/dns")
    severity = None
    if event_type == "dns":
        # Ответы не увеличивают число запросов клиента. У разных версий
        # Suricata названия отличаются: query/request и answer/response.
        if details.get("type") in ("answer", "response"):
            return None
        if details.get("type") not in ("query", "request"):
            raise ValueError("Неизвестный тип DNS-события")
    else:
        severity = details.get("severity")
        # bool наследует int, но True не является корректной severity.
        if (isinstance(severity, bool) or not isinstance(severity, int)
                or severity not in (1, 2, 3)):
            raise ValueError("severity должна быть 1, 2 или 3")
    timestamp = record.get("timestamp")
    if not isinstance(timestamp, str):
        raise ValueError("Нет строковой даты")
    # Замена Z сохраняет совместимость с datetime в Python 3.8.
    if timestamp.endswith("Z"):
        timestamp = timestamp[:-1] + "+00:00"
    elif len(timestamp) >= 5 and timestamp[-5] in "+-" and timestamp[-4:].isdigit():
        timestamp = timestamp[:-2] + ":" + timestamp[-2:]
    moment = datetime.fromisoformat(timestamp)
    if moment.utcoffset() is None:
        raise ValueError("В дате не указан часовой пояс")
    # Единый часовой пояс нужен для сравнения времени разных событий.
    timestamp = moment.astimezone(timezone.utc).isoformat()
    # Проверяем также диапазон дат, поддерживаемый анализом в pandas.
    pd.to_datetime(timestamp, utc=True, errors="raise")
    if not isinstance(record.get("src_ip"), str):
        raise ValueError("Нет строкового src_ip")
    # ip_address проверяет адрес и приводит IPv6 к единой записи.
    return {
        "timestamp": timestamp,
        "ip": str(ipaddress.ip_address(record["src_ip"])),
        "event_type": event_type,
        "severity": severity,
    }


def load_suricata(path):
    """Вернуть (events, status) из файла EVE JSONL по пути path.

    events содержит принятые записи, status — итог и счётчики строк.
    Ошибка одной строки не мешает чтению остальных строк файла.
    """
    events = []
    status = {
        "status": "empty", "path": str(path), "read_records": 0,
        "accepted_records": 0, "invalid_records": 0, "ignored_records": 0,
    }
    try:
        with open(path, "rb") as source:
            for number, line in enumerate(source, start=1):
                # Пустые строки не входят в счётчик прочитанных записей.
                if not line.strip():
                    continue
                status["read_records"] += 1
                try:
                    event = _parse_event(json.loads(line.decode("utf-8-sig")))
                except (ValueError, TypeError, OverflowError, RecursionError) as error:
                    status["invalid_records"] += 1
                    LOGGER.warning("Строка %s пропущена: %s", number, error)
                    continue
                if event is None:
                    # Пропуск по типу не считается повреждением данных.
                    status["ignored_records"] += 1
                else:
                    events.append(event)
    except (OSError, UnicodeError) as error:
        # Ошибка файла не удаляет уже принятые записи из events.
        status["error"] = type(error).__name__
        LOGGER.warning("Не удалось прочитать лог %s: %s", path, error)
    status["accepted_records"] = len(events)
    # partial: данные есть, но часть потеряна из-за ошибок. Без ошибок
    # и полезных событий остаётся empty, например для DNS-ответов.
    if status["invalid_records"] or "error" in status:
        status["status"] = "partial" if events else "error"
    elif events:
        status["status"] = "ok"
    return events, status


def _unknown(status):
    """Создать запись без репутации с причиной отсутствия данных."""
    # None — «неизвестно»; 0 означал бы проверку без срабатываний.
    return {"status": status, "malicious": None, "suspicious": None}


def _unique_ips(ips):
    """Подготовить словарь уникальных IP со статусом not_checked."""
    result = {}
    for value in ips:
        try:
            # Разные записи одного IPv6 дают один ключ словаря.
            value = str(ipaddress.ip_address(value))
        except ValueError:
            # Неверный адрес сохраняем, чтобы затем сообщить его статус.
            value = str(value)
        result[value] = _unknown("not_checked")
    return result


def _parse_reputation(payload, ip, status):
    """Извлечь проверенные счётчики из ответа VirusTotal для адреса ip.

    payload — разобранный JSON; status задаёт вызывающая функция:
    ok для live или demo для учебного ответа. Ошибки дают ValueError.
    """
    try:
        data = payload["data"]
        if data["type"] != "ip_address":
            raise ValueError("Неожиданный тип объекта")
        if not isinstance(data["id"], str):
            raise ValueError("IP в ответе должен быть строкой")
        # Чужой ответ нельзя случайно присоединить к проверяемому IP.
        if str(ipaddress.ip_address(data["id"])) != ip:
            raise ValueError("IP в ответе не совпадает с запросом")
        stats = data["attributes"]["last_analysis_stats"]
        if not isinstance(stats, dict):
            raise ValueError("Нет статистики детектирования")
        # Первые два поля обязательны, остальные проверяем при наличии.
        # Отрицательные значения и bool не подходят для счётчиков.
        for field in ("malicious", "suspicious", "harmless", "undetected"):
            if field in stats or field in ("malicious", "suspicious"):
                value = stats[field]
                if (isinstance(value, bool) or not isinstance(value, int)
                        or value < 0):
                    raise ValueError("Счётчик должен быть целым и >= 0")
        return {"status": status, "malicious": stats["malicious"],
                "suspicious": stats["suspicious"]}
    except (KeyError, TypeError) as error:
        # Единый тип ошибки упрощает обработку в demo и live функциях.
        raise ValueError("Неверная структура ответа VirusTotal") from error


def _source_status(mode, mapping, requests_made=0):
    """Собрать общий статус источника по результатам отдельных IP."""
    # Учитываются только успешно проверенные ответы, включая demo.
    loaded = sum(row["status"] in ("ok", "demo")
                 for row in mapping.values())
    state = "empty"
    if mapping:
        # ok: есть все ответы; partial: есть часть; error: нет ответов.
        # error здесь не означает аварийное завершение программы.
        state = "ok" if loaded == len(mapping) else "partial"
        if not loaded:
            state = "error"
    return {
        "mode": mode, "status": state, "requests_made": requests_made,
        # Учебные ответы не выдаются за успешные сетевые запросы.
        "successful_requests": loaded if mode == "live" else 0,
        "loaded_records": loaded,
    }


def load_demo_reputation(path, ips):
    """Вернуть (mapping, status) для IP из учебного JSON-файла path.

    mapping связывает IP с его статусом и двумя счётчиками репутации.
    Эта функция не обращается к API и не заменяет live автоматически.
    """
    mapping = _unique_ips(ips)
    try:
        with open(path, encoding="utf-8") as source:
            fixture = json.load(source)
        # Учебное происхождение файла должно быть обозначено явно.
        if fixture["_meta"]["synthetic"] is not True:
            raise ValueError("Нет явной отметки synthetic=true")
        responses = fixture["responses"]
        if not isinstance(responses, dict):
            raise ValueError("responses должен быть объектом")
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as error:
        LOGGER.warning("Демонстрационные ответы недоступны: %s", error)
        mapping = {ip: _unknown("demo_error") for ip in mapping}
        status = _source_status("demo", mapping)
        status.update(status="error", error=type(error).__name__)
        return mapping, status
    for ip in mapping:
        if ip not in responses:
            # Нет примера для IP — это неизвестная, а не нулевая оценка.
            mapping[ip] = _unknown("not_in_demo")
            continue
        try:
            mapping[ip] = _parse_reputation(responses[ip], ip, "demo")
        except ValueError as error:
            mapping[ip] = _unknown("invalid_response")
            LOGGER.warning("Демоответ для %s пропущен: %s", ip, error)
    status = _source_status("demo", mapping)
    status["path"] = str(path)
    return mapping, status


def fetch_virustotal(ips, api_key, config):
    """Вернуть (mapping, status) после запросов к VirusTotal IP API.

    ips — проверяемые адреса, api_key — ключ, config — настройки
    таймаута, интервала и числа попыток. Диапазоны настроек проверяются
    до вызова этой функции. Ключ в журнал не записывается.
    """
    mapping = _unique_ips(ips)
    if not isinstance(api_key, str) or not api_key.strip():
        # Без ключа запросов нет; вызывающий код продолжит анализ.
        LOGGER.warning("Нет VT_API_KEY: проверка VirusTotal пропущена")
        mapping = {ip: _unknown("missing_key") for ip in mapping}
        status = _source_status("live", mapping)
        status["status"] = "unavailable"
        return mapping, status
    timeout = config.get("api_timeout_seconds", 10)
    interval = config.get("api_interval_seconds", 16)
    request_limit = config.get("max_api_requests", 4)
    attempts = 0
    stopped = False
    # Session использует соединения повторно и закрывается в конце with.
    with requests.Session() as session:
        session.headers.update({"x-apikey": api_key.strip()})
        for ip in mapping:
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                mapping[ip] = _unknown("invalid_ip")
                continue
            if (not address.is_global or address.is_reserved
                    or address.is_multicast):
                # Внешнему сервису не отправляем внутренние и особые
                # адреса. Пропуски не расходуют лимит запросов.
                mapping[ip] = _unknown("non_public_ip")
                continue
            if stopped or attempts >= request_limit:
                # Цикл продолжается, чтобы назначить статус каждому IP,
                # но новые запросы после остановки уже не выполняются.
                reason = "skipped_after_error" if stopped else "request_limit"
                mapping[ip] = _unknown(reason)
                continue
            if attempts:
                # Пауза нужна перед второй и следующими попытками,
                # даже если предыдущая попытка завершилась ошибкой.
                time.sleep(interval)
            # Считаем попытку, а не только успешный HTTP-ответ.
            attempts += 1
            try:
                # Перенаправления отключены, чтобы не передать ключ
                # другому серверу. timeout ограничивает ожидание сети.
                response = session.get("{}/{}".format(VT_URL, ip),
                                       timeout=timeout, allow_redirects=False)
                if response.status_code != 200:
                    code = response.status_code
                    mapping[ip] = _unknown("http_{}".format(code))
                    LOGGER.warning("VirusTotal: HTTP %s для %s", code, ip)
                    # При проблеме доступа или квоты прекращаем запросы.
                    # Другие HTTP-коды не мешают проверить следующий IP.
                    stopped = code in (401, 403, 429)
                    continue
                mapping[ip] = _parse_reputation(response.json(), ip, "ok")
            except requests.Timeout:
                # Ошибка IP сохраняется в отчёте; повтора нет.
                mapping[ip] = _unknown("timeout")
                LOGGER.warning("VirusTotal: превышено время ожидания для %s",
                               ip)
            except ValueError:
                # Сюда попадают неверный JSON и неверная схема ответа.
                mapping[ip] = _unknown("invalid_response")
                LOGGER.warning("VirusTotal: некорректный ответ для %s", ip)
            except requests.RequestException:
                mapping[ip] = _unknown("network_error")
                LOGGER.warning("VirusTotal: сетевая ошибка для %s", ip)
    return mapping, _source_status("live", mapping, attempts)
