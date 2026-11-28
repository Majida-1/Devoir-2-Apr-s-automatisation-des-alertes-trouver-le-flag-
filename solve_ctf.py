#!/usr/bin/env python3
"""
Wazuh Advanced Analysis & Enrichment CTF - solveur automatisé.

Principe :
  1. Charger le NDJSON (1 alerte JSON par ligne).
  2. Pivoter sur `chain_id` : seules les alertes de la chaîne d'attaque comptent
     (les leurres, ex. ZmFrZV9mbGFn = "fake_flag", n'ont pas de chain_id).
  3. Extraire de ces alertes les fragments base64 (parcours récursif de tous
     les champs, découpage sur les caractères hors alphabet base64).
  4. Trier chronologiquement, puis chercher la sous-séquence contiguë dont la
     CONCATÉNATION (et non chaque fragment seul) se décode en `Wazuh{...}`.

Usage :
    python solve_ctf.py                      # fichier par défaut
    python solve_ctf.py mon_fichier.ndjson
"""
import base64
import json
import re
import sys

DEFAULT_FILE = "wazuh_alerts.ndjson"
FLAG_RE = re.compile(r"^Wazuh\{[\x20-\x7e]+\}$")
SPLIT_RE = re.compile(r"[^A-Za-z0-9+/=]+")   # tout ce qui n'est pas base64
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def load_ndjson(path):
    alerts = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"[!] ligne {n} ignorée (JSON invalide)", file=sys.stderr)
    return alerts


def find_key(obj, key):
    """Cherche récursivement la valeur d'une clé dans un dict/list imbriqué."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = find_key(v, key)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_key(v, key)
            if r is not None:
                return r
    return None


def iter_strings(obj):
    """Génère toutes les chaînes d'un objet JSON imbriqué."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_strings(v)


def looks_random(tok):
    """Profil « base64 aléatoire » : écarte mots du log, hashs hexa, etc."""
    if len(tok) < 6 or HEX_RE.match(tok):
        return False
    upper = sum(c.isupper() for c in tok)
    lower = sum(c.islower() for c in tok)
    return upper >= 2 and lower >= 2


def extract_fragments(chain_alerts):
    """Fragments candidats, ordonnés par horodatage, dédupliqués (1re occurrence)."""
    chain_alerts = sorted(chain_alerts, key=lambda a: a.get("timestamp", ""))
    seen, frags = set(), []
    for alert in chain_alerts:
        for s in iter_strings(alert):
            for tok in SPLIT_RE.split(s):
                if looks_random(tok) and tok not in seen:
                    seen.add(tok)
                    frags.append((alert.get("timestamp", ""), tok))
    return frags


def try_decode(b64):
    b64 += "=" * (-len(b64) % 4)
    try:
        txt = base64.b64decode(b64, validate=True).decode("utf-8")
    except Exception:
        return None
    return txt if FLAG_RE.match(txt) else None


def solve(frags):
    toks = [t for _, t in frags]
    for i in range(len(toks)):
        for j in range(i + 1, len(toks) + 1):
            flag = try_decode("".join(toks[i:j]))
            if flag:
                return flag, frags[i:j]
    return None, []


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_FILE
    alerts = load_ndjson(path)
    chain = [a for a in alerts if find_key(a, "chain_id")]
    print(f"[+] {len(alerts)} alertes chargées, {len(chain)} dans la chaîne")

    frags = extract_fragments(chain)
    flag, used = solve(frags)
    if not flag:
        print("[-] Aucun flag trouvé")
        sys.exit(1)

    print(f"[+] {len(used)} fragments réassemblés ({used[0][0]} -> {used[-1][0]})")
    for ts, tok in used:
        print(f"    {ts}  {tok}")
    print(f"[+] FLAG : {flag}")


if __name__ == "__main__":
    main()
