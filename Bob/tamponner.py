#!/usr/bin/env python3
"""Pose (ou met à jour) l'empreinte d'intégrité des scripts après une modification.

Usage :  python3 tamponner.py win_explorer.py terminal_psm.py …

Sans ce passage, un script modifié affiche au démarrage « n'est pas tel qu'il a été livré ».
Refuse aussi un script qui contient un caractère invisible écrit tel quel (espace insécable, U+2028,
U+2029, BOM…) : ces caractères disparaissent lors d'un copier-coller dans l'éditeur web de git ; il faut
les écrire en échappement (\\u00a0, \\u2029…).
Même calcul que dans les scripts eux-mêmes (fonctions _texte_compare, empreinte_fichier, reperes_fichier).
"""
import hashlib
import re
import sys
import unicodedata

EMP_RE = re.compile(r'^EMPREINTE = "[0-9a-f]*"', re.M)
REP_RE = re.compile(r'^REPERES = "[0-9a-f:,]*"', re.M)


def texte_compare(raw):
    text = raw.decode("utf-8", "replace")
    text = unicodedata.normalize("NFC", text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n"))
    text = "\n".join(line.rstrip(" \t") for line in text.split("\n")).rstrip("\n") + "\n"
    text = EMP_RE.sub('EMPREINTE = ""', text, count=1)
    return REP_RE.sub('REPERES = ""', text, count=1)


def empreinte(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def reperes(text, tranche=250):
    lines = text.split("\n")[:-1]
    parts = [hashlib.sha256("\n".join(lines[i:i + tranche]).encode("utf-8")).hexdigest()[:8]
             for i in range(0, len(lines), tranche)]
    return f"{len(lines)}:" + ",".join(parts)


def invisibles(text):
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        for c in line:
            if ord(c) > 127 and unicodedata.category(c) in ("Zs", "Zl", "Zp", "Cf", "Cc", "Co", "Cn"):
                out.append(f"ligne {n} : U+{ord(c):04X}")
    return out


def tamponner(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    src = raw.decode("utf-8")
    bad = invisibles(src)
    if bad:
        print(f"REFUS {path} : caractères invisibles écrits tels quels ({', '.join(bad[:5])})")
        return False
    if len(EMP_RE.findall(src)) != 1 or len(REP_RE.findall(src)) != 1:
        print(f"REFUS {path} : lignes EMPREINTE = \"…\" et REPERES = \"…\" introuvables (une de chaque)")
        return False
    norm = texte_compare(raw)
    h, rep = empreinte(norm), reperes(norm)
    src = EMP_RE.sub(f'EMPREINTE = "{h}"', src, count=1)
    src = REP_RE.sub(f'REPERES = "{rep}"', src, count=1)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(src)
    lines = src.rstrip("\n").split("\n")
    print(f"{path} : empreinte {h}, {len(lines)} lignes, dernière : {lines[-1].strip()}")
    return True


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(0 if all([tamponner(p) for p in sys.argv[1:]]) else 1)
