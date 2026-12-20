"""Сохранить отчёт JSON/CSV и два PNG без графического интерфейса.

Риск и действия уже рассчитаны; этот модуль только оформляет результат.
"""

import json
from pathlib import Path

import matplotlib
import pandas as pd
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator


# Позиции в трёх списках совпадают: уровень, русская подпись и цвет.
LEVELS = ["low", "medium", "high", "critical"]
LABELS = ["Низкий", "Средний", "Высокий", "Критический"]
COLORS = ["#349866", "#e5af39", "#e47a35", "#bb3548"]
REPORT_COLUMNS = [
    "ip", "event_count", "alert_count", "dns_count", "peak_dns_requests",
    "min_alert_severity", "first_seen", "last_seen", "vt_status",
    "vt_malicious", "vt_suspicious", "risk_score", "risk_level",
    "risk_is_partial", "reasons", "actions",
]


def write_json(path, data):
    """Сохранить русский текст и запретить нестандартные NaN в JSON."""
    with Path(path).open("w", encoding="utf-8") as file:
        # ensure_ascii=False оставляет кириллицу; indent делает отступы.
        # allow_nan=False не позволяет записать некорректные числа JSON.
        json.dump(data, file, ensure_ascii=False, indent=2, allow_nan=False)
        file.write("\n")


def save_reports(report, output_dir, report_format):
    """Записать выбранные отчёты и отдельную сводку запуска.

    report содержит метаданные и список threats. Возвращается None.
    Полезный результат — созданные файлы в output_dir.
    """
    output_dir = Path(output_dir)
    if report_format in ("json", "both"):
        write_json(output_dir / "report.json", report)
    if report_format in ("csv", "both"):
        rows = []
        for threat in report["threats"]:
            # Копия нужна, чтобы не заменить списки в исходном отчёте.
            row = dict(threat)
            # CSV — плоская таблица; список превращается в одну строку.
            row["reasons"] = "; ".join(row["reasons"])
            row["actions"] = "; ".join(row["actions"])
            row["mode"] = report["mode"]
            rows.append(row)
        columns = REPORT_COLUMNS + ["mode"]
        # Явные columns сохраняют заголовок даже при отсутствии угроз.
        # utf-8-sig помогает Excel определить кодировку русских строк.
        pd.DataFrame(rows, columns=columns).to_csv(
            output_dir / "report.csv", index=False, encoding="utf-8-sig"
        )
    # Метаданные сохраняются также при выборе только CSV.
    summary = {key: value for key, value in report.items() if key != "threats"}
    write_json(output_dir / "run_summary.json", summary)


def save_charts(threats, output_dir, mode, synthetic=False):
    """Сохранить активность подозрительных IP и распределение риска.

    Figure — весь рисунок, axis — область со столбцами и подписями.
    FigureCanvasAgg рисует PNG без окон; импорты остаются вверху файла.
    """
    output_dir = Path(output_dir)
    caption = "Учебные данные · demo" if mode == "demo" else "Режим API · live"
    if synthetic and mode == "live":
        caption = "Учебный лог · режим live"
    # Шрифт поддерживает кириллицу; layout оставляет место под подписи.
    matplotlib.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11})
    figure = Figure(figsize=(9, 5), constrained_layout=True)
    FigureCanvasAgg(figure)
    axis = figure.subplots()
    if threats:
        # Первый график сортируется по числу событий, а не по риску.
        top = sorted(threats, key=lambda row: row["event_count"],
                     reverse=True)[:5]
        colors = [COLORS[LEVELS.index(row["risk_level"])] for row in top]
        bars = axis.barh([row["ip"] for row in top],
                         [row["event_count"] for row in top], color=colors)
        axis.invert_yaxis()
        axis.bar_label(bars, padding=4)
        axis.set_xlim(0, max(1, max(row["event_count"] for row in top)) * 1.18)
    else:
        # Пустые данные тоже должны дать PNG с понятным сообщением.
        axis.text(0.5, 0.5, "Угрозы не обнаружены / нет доступных данных",
                  ha="center", va="center", transform=axis.transAxes)
        axis.set_yticks([])
    axis.set_title("Топ-5 подозрительных IP по числу событий\n" + caption)
    axis.set_xlabel("События: alert и DNS-запросы")
    axis.spines[["top", "right"]].set_visible(False)
    figure.savefig(output_dir / "top_ips.png", dpi=160)
    figure.clear()

    # Каждый IP учитывается один раз в своём уровне, а не по событиям.
    counts = [sum(row["risk_level"] == level for row in threats)
              for level in LEVELS]
    figure = Figure(figsize=(8, 5), constrained_layout=True)
    FigureCanvasAgg(figure)
    axis = figure.subplots()
    bars = axis.bar(LABELS, counts, color=COLORS, width=0.65)
    axis.bar_label(bars, padding=5)
    axis.set_ylim(0, max(1, max(counts)) + 1)
    axis.yaxis.set_major_locator(MaxNLocator(integer=True))
    axis.set_title("Распределение угроз по уровням риска\n" + caption)
    axis.set_ylabel("Количество IP с признаками угрозы")
    axis.spines[["top", "right"]].set_visible(False)
    figure.savefig(output_dir / "risk_levels.png", dpi=160)
    figure.clear()
