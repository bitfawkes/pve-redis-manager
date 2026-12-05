"""Parser/writer order-preserving per redis.conf.

Garantisce:
- round-trip esatto delle righe non modificate (commenti, blank, ordine);
- preservazione delle direttive sconosciute/custom (mai cancellate);
- modifica puntuale delle direttive esistenti mantenendo l'indentazione;
- inserimento di nuove direttive senza distruggere le personalizzazioni.
"""
import re

TOKEN_RE = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_-]*$')
NAME_RE = re.compile(r'^\s*([a-zA-Z][a-zA-Z0-9_-]*)\b')


def normalize_redis_value(name, value):
    """Normalizza rappresentazioni equivalenti per confronti runtime/disco."""
    if value is None:
        return None
    text = str(value).strip()
    size_match = re.fullmatch(
        r'([0-9]+(?:\.[0-9]+)?)(b|kb|mb|gb|tb|k|m|g|t|kib|mib|gib|tib)',
        text, re.I)
    if size_match:
        amount = float(size_match.group(1))
        unit = size_match.group(2).lower()
        base = 1024
        if unit.startswith("k"):
            exp = 1
        elif unit.startswith("m"):
            exp = 2
        elif unit.startswith("g"):
            exp = 3
        elif unit.startswith("t"):
            exp = 4
        else:
            exp = 0
        return str(int(amount * (base ** exp)))
    if name in ("maxmemory", "repl-backlog-size", "proto-max-bulk-len",
                "client-query-buffer-limit", "active-defrag-ignore-bytes"):
        if re.fullmatch(r'[0-9]+', text):
            return str(int(text))
    if text.lower() in ("yes", "on", "true", "1"):
        return "yes"
    if text.lower() in ("no", "off", "false", "0"):
        return "no"
    return text


class ConfParseError(Exception):
    def __init__(self, line_no, msg):
        super().__init__(f"riga {line_no}: {msg}")
        self.line_no = line_no


def split_args(text, line_no=0):
    """Tokenizza una riga come fa sdssplitargs di Redis: quote, escape, commenti."""
    args = []
    cur = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c == '#':
            break  # commento: resto della riga ignorato
        if c in ('"', "'"):
            quote = c
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == '\\' and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt in ('"', "'", '\\', 'n', 't', 'r', 'b', 'a', 'x'):
                        if nxt == 'n':
                            cur.append('\n')
                        elif nxt == 't':
                            cur.append('\t')
                        elif nxt == 'r':
                            cur.append('\r')
                        elif nxt == 'b':
                            cur.append('\b')
                        elif nxt == 'a':
                            cur.append('\a')
                        elif nxt == 'x' and i + 3 < n:
                            try:
                                cur.append(chr(int(text[i + 2:i + 4], 16)))
                                i += 3
                            except ValueError:
                                cur.append(nxt)
                        else:
                            cur.append(nxt)
                        i += 2
                        continue
                    raise ConfParseError(line_no, "escape non valido")
                if c == quote:
                    closed = True
                    i += 1
                    break
                cur.append(c)
                i += 1
            if not closed:
                raise ConfParseError(line_no, "virgolette non chiuse")
            continue
        # token non quotato
        while i < n and not text[i].isspace():
            if text[i] == '#':
                break
            cur.append(text[i])
            i += 1
        if cur:
            args.append(''.join(cur))
            cur = []
    if cur:
        args.append(''.join(cur))
    return args


class ConfEntry:
    __slots__ = ("kind", "name", "args", "raw", "line_no")

    def __init__(self, kind, name, args, raw, line_no):
        self.kind = kind       # "blank" | "comment" | "directive"
        self.name = name       # direttiva in minuscolo (None per blank/comment)
        self.args = args       # lista argomenti
        self.raw = raw         # testo originale (senza \n)
        self.line_no = line_no


class RedisConf:
    def __init__(self, text=None, path=None):
        self.path = path
        self.entries = []          # lista ConfEntry (ordine preservato)
        self._index = {}           # name -> lista di ConfEntry
        if text is not None:
            self.parse(text)

    # ---------------- parsing ----------------
    def parse(self, text):
        self.entries = []
        self._index = {}
        for i, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                self.entries.append(ConfEntry("blank", None, None, line, i))
                continue
            if stripped.startswith('#'):
                self.entries.append(ConfEntry("comment", None, None, line, i))
                continue
            m = NAME_RE.match(line)
            if not m:
                self.entries.append(ConfEntry("comment", None, None, line, i))
                continue
            name = m.group(1).lower()
            args = split_args(line[m.end(1):], i)
            if not args:
                # direttiva senza argomenti: mantenuta come riga custom
                args = split_args(line[m.end(1):], i) if line[m.end(1):].strip() else []
            entry = ConfEntry("directive", name, args, line, i)
            self.entries.append(entry)
            self._index.setdefault(name, []).append(entry)
        return self

    @classmethod
    def load(cls, path):
        with open(path, "r", encoding="utf-8") as f:
            c = cls(text=f.read(), path=path)
        return c

    # ---------------- query ----------------
    def get(self, name):
        """Valore della prima occorrenza: stringa per direttive singole, lista per multiple.

        Una direttiva senza argomenti (es. 'save ' o 'save ""') vale "": mai
        lista vuota (A05: evitava CONFIG SET save '[]')."""
        hits = self._index.get(name.lower(), [])
        if not hits:
            return None
        vals = [' '.join(e.args) for e in hits if e.args]
        if not vals:
            return ""
        if len(vals) == 1:
            return vals[0]
        return vals

    def get_all(self, name):
        return [' '.join(e.args) for e in self._index.get(name.lower(), []) if e.args]

    def names(self):
        return sorted(self._index.keys())

    def has(self, name):
        return bool(self.get(name))

    def directives(self):
        """Mappa name -> valore (stringa o lista), solo direttive."""
        return {n: self.get(n) for n in self.names()}

    # ---------------- editing ----------------
    def set(self, name, value, comment=None, insert_before=None, force_single=True):
        """Imposta una direttiva. Se esiste, sostituisce la prima occorrenza in loco
        (le eventuali occorrenze duplicate aggiuntive vengono rimosse se force_single).
        Se non esiste, la aggiunge (prima della direttiva indicata o in coda)."""
        name = name.lower()
        hits = self._index.get(name, [])
        value = str(value)
        # A05: valore vuoto esplicito (es. 'save ""', 'notify-keyspace-events ""')
        # deve essere serializzato QUOTATO: senza argomenti Redis rifiuta la riga
        # ("Bad directive or wrong number of arguments").
        if value == "":
            value = '""'
        if hits:
            entry = hits[0]
            indent = re.match(r'^\s*', entry.raw).group(0)
            head = f"{indent}{entry.name}"
            rest = re.match(r'^\s*[a-zA-Z][a-zA-Z0-9_-]*\s*', entry.raw).group(0)
            new_raw = f"{indent}{entry.name} {value}"
            if comment:
                new_raw += f"   # {comment}"
            entry.raw = new_raw
            entry.args = split_args(new_raw, entry.line_no)
            # rimuove duplicati oltre la prima (opzionale)
            for extra in hits[1:]:
                if force_single and extra in self.entries:
                    self.entries.remove(extra)
            self._rebuild_index()
            return entry
        # nuova direttiva
        new_raw = f"{name} {value}"
        if comment:
            new_raw += f"   # {comment}"
        entry = ConfEntry("directive", name, split_args(new_raw, 0), new_raw, 0)
        if insert_before:
            idx = self._find_first(insert_before)
            if idx is not None:
                self.entries.insert(idx, entry)
            else:
                self.entries.append(entry)
        else:
            self.entries.append(entry)
        self._rebuild_index()
        return entry

    def delete(self, name):
        name = name.lower()
        removed = 0
        for e in list(self._index.get(name, [])):
            if e in self.entries:
                self.entries.remove(e)
                removed += 1
        self._rebuild_index()
        return removed

    def add_comment(self, text):
        e = ConfEntry("comment", None, None, f"# {text}", 0)
        self.entries.append(e)
        return e

    def _find_first(self, name):
        name = name.lower()
        for i, e in enumerate(self.entries):
            if e.kind == "directive" and e.name == name:
                return i
        return None

    def _rebuild_index(self):
        self._index = {}
        for e in self.entries:
            if e.kind == "directive":
                self._index.setdefault(e.name, []).append(e)

    # ---------------- output ----------------
    def text(self):
        return "\n".join(e.raw for e in self.entries) + "\n"

    def save(self, path=None):
        path = path or self.path
        if not path:
            raise ValueError("nessun percorso di salvataggio")
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.text())

    def dict_view(self):
        """Vista strutturata per la GUI: direttive, commenti, custom."""
        out = []
        for e in self.entries:
            if e.kind == "directive":
                out.append({"kind": "directive", "name": e.name,
                            "value": ' '.join(e.args), "line": e.line_no})
            else:
                out.append({"kind": e.kind, "raw": e.raw, "line": e.line_no})
        return out
