"""Diff configurazioni: diff testuale unificato + diff strutturato per direttive."""
import difflib


def unified_diff(a_text, b_text, a_label="a", b_label="b"):
    return list(difflib.unified_diff(
        a_text.splitlines(), b_text.splitlines(),
        fromfile=a_label, tofile=b_label, lineterm=""))


def structured_diff(a_conf, b_conf):
    """Confronto tra due RedisConf: direttive aggiunte, rimosse, cambiate."""
    a = a_conf.directives()
    b = b_conf.directives()
    added, removed, changed, unchanged = [], [], [], []
    for name in sorted(set(a) | set(b)):
        va, vb = a.get(name), b.get(name)
        if name not in b:
            removed.append({"name": name, "old": va})
        elif name not in a:
            added.append({"name": name, "new": vb})
        elif va != vb:
            changed.append({"name": name, "old": va, "new": vb})
        else:
            unchanged.append({"name": name, "value": va})
    return {"added": added, "removed": removed,
            "changed": changed, "unchanged": unchanged}
