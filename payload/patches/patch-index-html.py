#!/usr/bin/env python3
"""Patch deterministico e idempotente di /usr/share/pve-manager/index.html.tpl.

Inserisce il tag <script> di pve-redis.js PRIMA dell'ancora nativa:

    <script type="text/javascript">
    if (typeof(PVE) === 'undefined') PVE = {};

Se l'ancora non esiste la patch NON viene applicata (incompatibilità) e il
processo termina con codice 2. Eventuali tag di versioni precedenti vengono
rimossi prima dell'inserimento.

Uso: patch-index-html.py <index.html.tpl> <versione> [file-backup]
"""
import os
import re
import shutil
import sys


def main():
    if len(sys.argv) < 3:
        print("uso: patch-index-html.py <tpl> <versione> [backup]", file=sys.stderr)
        return 1

    tpl = sys.argv[1]
    version = sys.argv[2]
    backup = sys.argv[3] if len(sys.argv) > 3 else None

    with open(tpl, "r", encoding="utf-8") as f:
        original = f.read()

    anchor = ('    <script type="text/javascript">\n'
              "    if (typeof(PVE) === 'undefined') PVE = {};")
    tag = ('    <script type="text/javascript" '
           f'src="/pve2/js/pve-redis.js?ver={version}"></script>\n')

    if anchor not in original:
        print("INCOMPATIBILE: ancora non trovata in index.html.tpl",
              file=sys.stderr)
        return 2

    # rimuove eventuali tag di versioni precedenti, poi inserisce quello
    # attuale (idempotente)
    content = re.sub(r'[ \t]*<script[^>]*pve-redis\.js[^>]*></script>\n',
                     '', original)
    new_content = content.replace(anchor, tag + anchor)

    if new_content == original:
        print("already patched")
        return 0

    if backup and not os.path.isfile(backup):
        shutil.copy2(tpl, backup)
        print(f"backup originale: {backup}")

    with open(tpl, "w", encoding="utf-8") as f:
        f.write(new_content)
    print("patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
