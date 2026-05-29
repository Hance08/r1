"""Pre-defined threat hunting query templates."""

from __future__ import annotations

TEMPLATES: list[dict[str, str]] = [
    {
        "name": "Port Scan 偵測",
        "category": "Recon",
        "query": "找出在短時間內對大量不同 port 發起連線的來源 IP",
    },
    {
        "name": "網路掃描偵測",
        "category": "Recon",
        "query": "找出對大量不同目標 IP 發起連線的來源 IP",
    },
    {
        "name": "C2 Beacon 偵測",
        "category": "C2",
        "query": "找出以固定時間間隔重複連線到同一外部 IP 的內部主機",
    },
    {
        "name": "內網橫向移動",
        "category": "Lateral",
        "query": "分析內部 IP 之間的異常連線模式，找出可能的橫向移動",
    },
    {
        "name": "資料外洩偵測",
        "category": "Exfil",
        "query": "找出對外傳送異常大量流量或連線的內部 IP",
    },
    {
        "name": "被阻擋流量分析",
        "category": "Anomaly",
        "query": "分析被防火牆 block 的流量，找出最頻繁被阻擋的來源和目的",
    },
]
