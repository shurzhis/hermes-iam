import json
import sys
from asgiref.sync import sync_to_async
from django.apps import apps

def _collect_soc_snapshot() -> dict:
    app_cfg = apps.get_app_config("iam")
    models_by_name = {m.__name__: m for m in app_cfg.get_models()}

    telemetry_cls = models_by_name.get("TelemetryLog")
    finding_cls = models_by_name.get("SecurityFinding")
    ban_cls = models_by_name.get("BannedIP")

    total_events = telemetry_cls.objects.count() if telemetry_cls else 0
    total_findings = finding_cls.objects.count() if finding_cls else 0
    total_bans = ban_cls.objects.count() if ban_cls else 0

    recent_bans = []
    if ban_cls:
        for row in ban_cls.objects.order_by("-pk").values()[:5]:
            recent_bans.append({
                "ip": row.get("ip_address") or row.get("ip"),
                "motivo": (row.get("reason") or "")[:80],
                "pais": row.get("country") or "",
                "ciudad": row.get("city") or "",
                "isp": (row.get("isp") or "")[:40],
            })

    recent_findings = []
    if finding_cls:
        for row in finding_cls.objects.order_by("-pk").values()[:5]:
            recent_findings.append({
                "tipo": row.get("attack_type") or row.get("event_type"),
                "severidad": row.get("severity"),
                "riesgo": row.get("risk_score"),
                "ip": row.get("source_ip"),
                "diagnostico": (row.get("ai_diagnosis") or "")[:110],
            })

    return {
        "total_eventos": total_events,
        "total_vulnerabilidades": total_findings,
        "total_ips_bloqueadas": total_bans,
        "ultimas_ips_bloqueadas": recent_bans,
        "ultimas_vulnerabilidades": recent_findings,
    }

def get_live_soc_context() -> str:
    if "test" in sys.argv:
        return ""
    try:
        snap = _collect_soc_snapshot()
        nl = chr(10)
        return (
            "[DATOS EN VIVO DEL PANEL SOC HERMES-IAM]" + nl
            + json.dumps(snap, default=str, ensure_ascii=False) + nl
            + "Responde en espanol breve y directo usando estos datos reales." + nl + nl
        )
    except Exception:
        return ""

async def aget_live_soc_context() -> str:
    if "test" in sys.argv:
        return ""
    return await sync_to_async(get_live_soc_context, thread_sensitive=True)()

def _build_soc_fallback_sync() -> dict:
    snap = _collect_soc_snapshot()
    nl = chr(10)

    bans_parts = []
    for b in snap["ultimas_ips_bloqueadas"]:
        ip_val = b.get("ip")
        pais_val = b.get("pais") or "N/A"
        motivo_val = b.get("motivo") or "bloqueada"
        bans_parts.append(f"{ip_val} ({pais_val} - {motivo_val})")
    bans_txt = ", ".join(bans_parts) or "ninguna registrada"

    findings_parts = []
    for f in snap["ultimas_vulnerabilidades"]:
        tipo_val = f.get("tipo")
        sev_val = f.get("severidad")
        riesgo_val = f.get("riesgo")
        findings_parts.append(f"{tipo_val} [{sev_val}, riesgo {riesgo_val}]")
    findings_txt = ", ".join(findings_parts) or "sin hallazgos recientes"

    diagnosis = (
        f"Resumen en vivo del panel SOC Hermes-IAM: {snap.get("total_eventos")} eventos en telemetria, "
        f"{snap.get("total_vulnerabilidades")} hallazgos registrados y {snap.get("total_ips_bloqueadas")} IPs bloqueadas. "
        f"Ultimas vulnerabilidades detectadas: {findings_txt}. "
        f"Ultimas IPs bloqueadas: {bans_txt}."
    )
    spoken = (
        f"Resumen del panel Hermes: hay {snap.get("total_eventos")} eventos registrados, "
        f"{snap.get("total_vulnerabilidades")} vulnerabilidades detectadas y {snap.get("total_ips_bloqueadas")} IPs bloqueadas. "
        f"Ultimos hallazgos: {findings_txt}. IPs bloqueadas: {bans_txt}."
    ).replace(nl, " ")[:550]

    return {"ai_diagnosis": diagnosis, "spoken_reply": spoken}

async def abuild_soc_fallback() -> dict:
    return await sync_to_async(_build_soc_fallback_sync, thread_sensitive=True)()
