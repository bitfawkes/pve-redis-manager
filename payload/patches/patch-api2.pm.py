#!/usr/bin/env python3
"""Patch deterministico e idempotente di /usr/share/perl5/PVE/API2.pm.

Aggiunge la registrazione del proxy Redis senza MAI rimuovere o riscrivere
registrazioni esistenti. Questo e' il punto critico della convivenza con
pve-ram-manager: una versione precedente ricostruiva il file troncando tutto
cio' che seguiva l'ancora "plugins", cancellando la registrazione di
PVE::API2::RAMManager e lasciando un modulo non compilabile.

Strategia (solo aggiunte, mai sostituzioni):
  1. se manca "use PVE::API2::Redis;", la si inserisce in ordine alfabetico
     fra le altre "use PVE::API2::*";
  2. se manca il register_method per PVE::API2::Redis, lo si aggiunge prima
     della registrazione di PVE::API2::Pool (o in coda se Pool non esiste).

Ogni altro contenuto del file resta intatto. Se le ancore mancano la patch
non viene applicata e il processo esce con codice 2.

Uso: patch-api2.pm.py <API2.pm> [file-backup]
"""
import os
import re
import shutil
import sys

USE_LINE = "use PVE::API2::Redis;\n"

REDIS_BLOCK = (
    '__PACKAGE__->register_method({\n'
    '    subclass => "PVE::API2::Redis",\n'
    "    path => 'redis',\n"
    "    # l'intera URI residua (anche annidata) va al proxy\n"
    "    fragmentDelimiter => '',\n"
    "});\n\n"
)


def main():
    if len(sys.argv) < 2:
        print("uso: patch-api2.pm.py <API2.pm> [backup]", file=sys.stderr)
        return 1

    api2 = sys.argv[1]
    backup = sys.argv[2] if len(sys.argv) > 2 else None

    with open(api2, "r", encoding="utf-8") as f:
        original = f.read()

    content = original

    if USE_LINE not in content:
        uses = list(re.finditer(r"^use PVE::API2::[A-Za-z0-9_:]+;\n",
                                content, re.MULTILINE))
        if not uses:
            print("INCOMPATIBILE: nessuna riga 'use PVE::API2::*' in API2.pm",
                  file=sys.stderr)
            return 2

        pos = None
        for m in uses:
            name = m.group(0).strip().rstrip(";").split("::")[-1]
            if name > "Redis":
                pos = m.start()
                break
        if pos is None:
            pos = uses[-1].end()

        content = content[:pos] + USE_LINE + content[pos:]

    if 'subclass => "PVE::API2::Redis"' not in content:
        m_pool = re.search(r'__PACKAGE__->register_method\(\{\n'
                           r'    subclass => "PVE::API2::Pool",',
                           content)
        if m_pool:
            pos = m_pool.start()
        else:
            regs = list(re.finditer(
                r"__PACKAGE__->register_method\(\{[^}]*\}\);\n", content))
            if not regs:
                print("INCOMPATIBILE: nessuna register_method in API2.pm",
                      file=sys.stderr)
                return 2
            pos = regs[-1].end()

        content = content[:pos] + REDIS_BLOCK + content[pos:]

    if content == original:
        print("already patched")
        return 0

    if backup and not os.path.isfile(backup):
        shutil.copy2(api2, backup)
        print(f"backup originale: {backup}")

    with open(api2, "w", encoding="utf-8") as f:
        f.write(content)
    print("patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
