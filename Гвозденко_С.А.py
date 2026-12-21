import json, requests, pandas as pd, matplotlib.pyplot as plt
from pathlib import Path

LOG = Path("suricata.log")
API_URL = ""  # указать реальный URL API при наличии ключа
plt.rcParams["font.family"] = "DejaVu Sans"

def запрос_api():
    # Имитация ответа API VirusTotal/Vulners
    if API_URL:
        return requests.get(API_URL, timeout=5).json()
    return {
        "ip": [
            {"ip": "45.33.32.156", "malicious": True, "score": 95},
            {"ip": "8.8.8.8", "malicious": False, "score": 0}
        ],
        "vulns": [
            {"cve": "CVE-2024-0001", "cvss": 9.8},
            {"cve": "CVE-2024-0002", "cvss": 5.0}
        ]
    }

def сбор_данных():
    # Этап 1. Сбор данных
    if not LOG.exists():
        LOG.write_text("\n".join(json.dumps(x) for x in [
            {"src_ip": "10.0.0.5", "dns_query": "bad1.example"},
            {"src_ip": "10.0.0.5", "dns_query": "bad2.example"},
            {"src_ip": "10.0.0.5", "dns_query": "bad3.example"},
            {"src_ip": "10.0.0.6", "dns_query": "ok.example"}
        ]), encoding="utf-8")
    логи = [json.loads(s) for s in LOG.read_text(encoding="utf-8").splitlines() if s.strip()]
    return логи, запрос_api()

def анализ_данных(логи, api):
    # Этап 2. Анализ данных
    угрозы = []
    df = pd.DataFrame(логи)

    if not df.empty:
        частые = df.groupby("src_ip").size()
        for ip, n in частые[частые >= 3].items():
            угрозы.append({
                "тип": "Подозрительный трафик",
                "объект": ip,
                "описание": f"{n} DNS-запросов",
                "балл": n
            })

    for x in api.get("ip", []):
        if x.get("malicious"):
            угрозы.append({
                "тип": "Вредоносный IP",
                "объект": x["ip"],
                "описание": "API: malicious",
                "балл": x.get("score", 0)
            })

    for v in api.get("vulns", []):
        if v.get("cvss", 0) >= 7:
            угрозы.append({
                "тип": "Уязвимость",
                "объект": v["cve"],
                "описание": f"CVSS {v['cvss']}",
                "балл": v["cvss"]
            })

    return pd.DataFrame(угрозы)

def реагирование(df):
    # Этап 3. Реагирование на угрозы
    if df.empty:
        print("Угроз не найдено")
        return

    for _, r in df.iterrows():
        print(f"УГРОЗА: {r['тип']} — {r['объект']} ({r['описание']})")
        if r["тип"] == "Вредоносный IP" or r["тип"] == "Подозрительный трафик":
            print(f"БЛОКИРОВКА IP {r['объект']} (имитация)")
        print("УВЕДОМЛЕНИЕ: отправлено в Telegram/email (имитация)")

def отчёт(df):
    # Этап 4. Формирование отчёта и визуализация
    df.to_json("отчёт.json", orient="records", force_ascii=False, indent=2)
    df.to_csv("отчёт.csv", index=False, encoding="utf-8")

    if df.empty:
        print("Нет данных для графика")
        return

    топ = df["объект"].value_counts().head(5)
    топ.plot(kind="bar", title="Топ-5 объектов угроз")
    plt.tight_layout()
    plt.savefig("график.png")
    print("Сохранено: отчёт.json, отчёт.csv, график.png")

if __name__ == "__main__":
    логи, api = сбор_данных()
    df = анализ_данных(логи, api)
    реагирование(df)
    отчёт(df)