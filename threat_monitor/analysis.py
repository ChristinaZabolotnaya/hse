"""Агрегация событий, сопоставление IP и учебная оценка риска.

Модуль получает уже проверенные данные из sources.py. Он не выполняет
сетевые запросы и не блокирует адреса: только готовит результат анализа.
"""

import pandas as pd


def _peak_in_window(timestamps, window_seconds):
    """Вернуть максимум запросов в скользящем окне (t - окно, t].

    Правая граница — время очередного DNS-запроса. Левая исключена:
    при окне 60 секунд запрос ровно минутной давности не учитывается.
    """
    # Сортировка нужна, даже если исходный файл записан не по времени.
    times = sorted(timestamps)
    # Timedelta — длительность, которую можно вычитать из времени.
    window = pd.Timedelta(seconds=window_seconds)
    # left и right — индексы первого и последнего запроса в окне.
    left = 0
    # При пустом списке цикл не выполнится, и результат останется нулём.
    peak = 0
    for right, timestamp in enumerate(times):
        # Убираем старые запросы, включая точную левую границу окна.
        # left движется вперёд: весь список заново не просматриваем.
        while times[left] <= timestamp - window:
            left += 1
        # Оба индекса входят в окно, поэтому к разности прибавляем 1.
        peak = max(peak, right - left + 1)
    return peak


def aggregate_events(events, dns_window_seconds):
    """Собрать статистику проверенных событий alert и DNS по IP.

    events — список словарей с timestamp, ip, event_type и severity.
    Результат — список словарей: одна строка статистики на каждый IP.
    """
    if dns_window_seconds <= 0:
        raise ValueError("Размер окна DNS должен быть положительным.")
    # Пустые исходные данные дают пустую статистику, без выдуманных IP.
    if not events:
        return []

    # DataFrame превращает список словарей в таблицу строк и столбцов.
    frame = pd.DataFrame(events)
    # Отдельный разбор поддерживает ISO-даты с долями секунды и без них.
    # utc=True приводит разные часовые пояса к общей шкале времени UTC.
    frame["time"] = [
        pd.to_datetime(value, utc=True) for value in frame["timestamp"]
    ]
    result = []
    # groupby выделяет строки одного IP; sort=True упорядочивает группы.
    for ip, group in frame.groupby("ip", sort=True):
        # Сравнение даёт маску True/False для отбора нужных строк.
        alerts = group[group["event_type"] == "alert"]
        dns = group[group["event_type"] == "dns"]
        # У DNS нет severity; dropna исключает отсутствующие значения.
        severities = alerts["severity"].dropna()
        result.append({
            "ip": ip,
            "event_count": int(len(group)),
            "alert_count": int(len(alerts)),
            "dns_count": int(len(dns)),
            "peak_dns_requests": _peak_in_window(
                dns["time"], dns_window_seconds
            ),
            # В Suricata меньшее число severity означает большую угрозу.
            # None сохраняет отсутствие оценки, а не заменяет её нулём.
            "min_alert_severity": (
                int(severities.min()) if not severities.empty else None
            ),
            # ISO-строки сохраняются в JSON без особого кодировщика.
            "first_seen": group["time"].min().isoformat(),
            "last_seen": group["time"].max().isoformat(),
        })
    return result


def get_risk_level(score, config):
    """Определить уровень риска по границам из конфигурации."""
    # Идём от большего порога к меньшему: 80 не должно стать medium.
    # Равенство порогу входит в более высокий уровень благодаря >=.
    if score >= config["risk_critical"]:
        return "critical"
    if score >= config["risk_high"]:
        return "high"
    if score >= config["risk_medium"]:
        return "medium"
    return "low"


def _empty_statistics(ip):
    """Подготовить строку для IP, отсутствующего в логах.

    Адрес может прийти через extra_ips и проверяться только в API.
    Событий нет: счётчики равны 0, а даты и severity равны None.
    """
    return {
        "ip": ip,
        "event_count": 0,
        "alert_count": 0,
        "dns_count": 0,
        "peak_dns_requests": 0,
        "min_alert_severity": None,
        "first_seen": None,
        "last_seen": None,
    }


def assess_threats(aggregated, reputation, config):
    """Сопоставить источники по IP, выбрать угрозы и рассчитать риск.

    aggregated — статистика логов; reputation — словарь ответов по IP.
    config содержит пороги отбора, нормирования и уровней риска.
    Возвращается список угроз от наибольшего риска к наименьшему.
    """
    # Индекс по IP даёт статистику без повторного обхода списка.
    by_ip = {row["ip"]: row for row in aggregated}
    # План исполнит monitor.py; здесь настройки сети не меняются.
    # Для critical нужны уведомление и имитация блокировки вместе.
    actions = {
        "low": ["log"],
        "medium": ["log", "review"],
        "high": ["log", "notify"],
        "critical": ["log", "notify", "simulate_block"],
    }
    threats = []
    # Множества убирают повторы, а | объединяет IP из обоих источников.
    # Поэтому сохраняются и адреса API, для которых логов вообще нет.
    for ip in sorted(set(by_ip) | set(reputation)):
        # dict создаёт копию: новые поля не изменят входную таблицу.
        row = dict(by_ip.get(ip, _empty_statistics(ip)))
        info = reputation.get(ip, {})
        status = info.get("status", "not_queried")
        # Ноль детектов — известный ответ; None — отсутствие информации.
        # Ошибка API не означает подтверждённый нулевой результат.
        # demo разрешён только как явно обозначенный учебный источник.
        known = (
            status in {"ok", "demo"}
            and info.get("malicious") is not None
        )
        malicious = int(info["malicious"]) if known else None
        # suspicious сохраняется для отчёта, но не входит в эту формулу.
        suspicious = info.get("suspicious") if known else None

        # Хватит любого условия; при нескольких сохраняем все причины.
        reasons = []
        if row["alert_count"] > 0:
            reasons.append("Срабатывания Suricata: {}".format(
                row["alert_count"]
            ))
        if row["peak_dns_requests"] >= config["dns_threshold"]:
            reasons.append("Пик DNS-запросов в окне: {}".format(
                row["peak_dns_requests"]
            ))
        if known and malicious >= config["vt_malicious_threshold"]:
            reasons.append("VirusTotal: malicious={}".format(malicious))
        # Адрес без признаков угрозы не включаем в список угроз.
        if not reasons:
            continue

        # Фактор 1: число событий, максимум 30 баллов. min(..., 1)
        # ограничивает вклад при числе событий выше опорного значения.
        frequency_score = 30 * min(
            row["event_count"] / config["event_reference_count"], 1
        )
        # Фактор 2: наиболее важный alert, максимум 20 баллов.
        # Если alert нет, get(..., 0) возвращает нулевой вклад.
        severity_score = {1: 20, 2: 10, 3: 5}.get(
            row["min_alert_severity"], 0
        )
        # Фактор 3: число malicious в VirusTotal, максимум 50 баллов.
        # Без репутации вклад 0, но оценка помечается как неполная.
        reputation_score = (
            50 * min(malicious / config["vt_reference_count"], 1)
            if known else 0
        )
        # Максимум: 30 + 20 + 50 = 100. Это учебная оценка, не CVSS.
        # Пример demo-IP 198.51.100.20 с config.example.json:
        # 8 событий, severity=2, malicious=7 дают 12 + 10 + 35 = 57.
        # По умолчанию 57 соответствует уровню high.
        score = round(frequency_score + severity_score + reputation_score, 1)
        level = get_risk_level(score, config)
        row.update({
            "vt_status": status,
            "vt_malicious": malicious,
            "vt_suspicious": suspicious,
            "risk_score": score,
            "risk_level": level,
            # Неполная оценка: данные репутации не удалось получить.
            "risk_is_partial": not known,
            "reasons": reasons,
            # Отдельная копия списка действий принадлежит каждой угрозе.
            "actions": list(actions[level]),
        })
        threats.append(row)

    # Минус перед баллом даёт убывание; равные баллы сортируются по IP.
    # IP здесь строки: порядок стабильный, но не числовой.
    return sorted(threats, key=lambda row: (-row["risk_score"], row["ip"]))
