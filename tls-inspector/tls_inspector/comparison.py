"""Comparaciones conservadoras: ausencia de datos no implica mejora."""
def compare(before, after):
    context = ("mode", "source", "target")
    warnings = [f"Contexto distinto: {key}" for key in context if before[key] != after[key]]
    changes = []
    for field in sorted(set(before["observations"]) | set(after["observations"])):
        old, new = before["observations"].get(field), after["observations"].get(field)
        a = None if old is None else {"value": old["value"], "level": old["level"]}
        b = None if new is None else {"value": new["value"], "level": new["level"]}
        if a != b:
            changes.append({"field": field, "before": a, "after": b,
                            "meaning": "dato ausente; no implica mejora" if a is None or b is None or a["value"] is None or b["value"] is None else "cambio de evidencia; sin puntaje"})
    return {"before_id": before["id"], "after_id": after["id"], "comparable_context": not warnings,
            "warnings": warnings, "before_time": before["observed_at_utc"], "after_time": after["observed_at_utc"], "changes": changes}
