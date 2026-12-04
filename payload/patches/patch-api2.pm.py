#!/usr/bin/env python3
"""Patch deterministico e idempotente di /usr/share/perl5/PVE/API2.pm.

Applica SOLO le due modifiche dell'integrazione:
  1. 'use PVE::API2::Redis;' dopo la sezione 'use PVE::API2::Plugins;'
  2. registrazione della route 'redis' con fragmentDelimiter => '' subito
     dopo il blocco 'path => plugins'.

Se le ancore non esistono la patch NON viene applicata (incompatibilità) e il
processo termina con codice 2. Entrambe le sezioni vengono ricostruite in modo
deterministico, quindi rieseguire la patch è sicuro (idempotente).

Uso: patch-api2.pm.py <API2.pm> [file-backup]
"""
import shutil
import sys


def main():
    if len(sys.argv) < 2:
        print("uso: patch-api2.pm.py <API2.pm> [backup]", file=sys.stderr)
        return 1

    api2 = sys.argv[1]
    backup = sys.argv[2] if len(sys.argv) > 2 else None

    with open(api2, "r", encoding="utf-8") as f:
        original = f.read()

    # --- sezione use: ricostruzione deterministica (idempotente) ---
    start = 'use PVE::API2::Plugins;\n'
    end = 'use PVE::API2::Pool;\n'
    if start not in original or end not in original:
        print("INCOMPATIBILE: sezione use non trovata in API2.pm",
              file=sys.stderr)
        return 2
    content = original[:original.index(start) + len(start)]
    content += '\nuse PVE::API2::Redis;\n'
    content += original[original.index(end):]

    # --- sezione registrazioni: ricostruzione deterministica ---
    anchor = "    path => 'plugins',\n});\n"
    pool = '__PACKAGE__->register_method({\n    subclass => "PVE::API2::Pool",'
    if anchor not in content or pool not in content:
        print("INCOMPATIBILE: blocchi di registrazione non trovati in API2.pm",
              file=sys.stderr)
        return 2
    content = content[:content.index(anchor) + len(anchor)]
    content += ('\n__PACKAGE__->register_method({\n'
                '    subclass => "PVE::API2::Redis",\n'
                "    path => 'redis',\n"
                "    # l'intera URI residua (anche annidata) va al proxy\n"
                "    fragmentDelimiter => '',\n"
                '});\n')
    content += original[original.index(pool):]

    if content == original:
        print("already patched")
        return 0

    if backup and not __import__("os").path.isfile(backup):
        shutil.copy2(api2, backup)
        print(f"backup originale: {backup}")

    with open(api2, "w", encoding="utf-8") as f:
        f.write(content)
    print("patched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
