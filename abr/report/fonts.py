"""Report typography: font stacks per brand, optional web-font fallbacks, optional embedded font files.

The MongoDB brand fonts (Euclid Circular A, MongoDB Value Serif) are licensed and are never shipped
in this repository. The `mongodb` brand names them first in each stack, so they render wherever the
viewer has them installed. Bundled open-licensed stand-ins are embedded for everyone else. Licensed font files
you are entitled to can be embedded into a private report with --font-dir.
"""
import base64
import os
import re
from typing import Dict, List, Optional, Tuple

SYSTEM_SANS = '-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif'
SYSTEM_MONO = 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace'

BRANDS: Dict[str, Dict[str, str]] = {
    "default": {"body": SYSTEM_SANS, "display": SYSTEM_SANS, "mono": SYSTEM_MONO, "google": ""},
    "mongodb": {
        "body": f'"Euclid Circular A","DM Sans",{SYSTEM_SANS}',
        "display": f'"MongoDB Value Serif","Source Serif 4",Georgia,"Times New Roman",serif',
        "mono": f'"Source Code Pro",{SYSTEM_MONO}',
        "bundled": "yes",
    },
}

# Free stand-ins bundled with the tool (SIL Open Font License; license texts alongside the files).
# Embedded into every --brand mongodb report so it renders the same everywhere, including offline.
ASSET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "fonts")
BUNDLED = [
    ("DM Sans", "DMSans-Variable-latin.woff2", "400 700"),
    ("Source Serif 4", "SourceSerif4-Variable-latin.woff2", "500 600"),
    ("Source Code Pro", "SourceCodePro-Variable-latin.woff2", "400 600"),
]


def bundled_faces() -> str:
    css = []
    for family, fname, weights in BUNDLED:
        with open(os.path.join(ASSET_DIR, fname), "rb") as fh:
            data = base64.b64encode(fh.read()).decode()
        css.append(f'@font-face{{font-family:"{family}";font-weight:{weights};font-style:normal;font-display:swap;'
                   f'src:url(data:font/woff2;base64,{data}) format("woff2")}}')
    return "\n".join(css)

# Filename patterns -> family. Weight is inferred from the filename.
FAMILY_PATTERNS: List[Tuple[str, str]] = [
    (r"euclid[\s_-]*circular[\s_-]*a", "Euclid Circular A"),
    (r"(mongodb[\s_-]*)?value[\s_-]*serif", "MongoDB Value Serif"),
    (r"source[\s_-]*code[\s_-]*pro", "Source Code Pro"),
]
WEIGHTS = [("extralight", 200), ("ultralight", 200), ("semibold", 600), ("demibold", 600), ("extrabold", 800),
           ("ultrabold", 800), ("light", 300), ("regular", 400), ("book", 400), ("medium", 500), ("bold", 700),
           ("black", 900), ("heavy", 900)]
FORMATS = {".woff2": ("font/woff2", "woff2"), ".woff": ("font/woff", "woff"),
           ".otf": ("font/otf", "opentype"), ".ttf": ("font/ttf", "truetype")}
MAX_EMBED_BYTES = 6 * 1024 * 1024


def _weight(name: str) -> int:
    n = re.sub(r"[\s_-]", "", name.lower())
    for key, w in WEIGHTS:
        if key in n:
            return w
    return 400


def embed_font_dir(directory: str) -> Tuple[str, List[str]]:
    """Return (@font-face CSS, list of embedded file names) for recognised brand fonts in `directory`.

    Prefers woff2 > woff > otf > ttf for each (family, weight, style); skips files over the size cap."""
    best: Dict[Tuple[str, int, str], Tuple[int, str]] = {}
    rank = {".woff2": 0, ".woff": 1, ".otf": 2, ".ttf": 3}
    for root, _dirs, files in os.walk(directory):
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if ext not in FORMATS:
                continue
            family = next((fam for pat, fam in FAMILY_PATTERNS if re.search(pat, fname, re.I)), None)
            if not family:
                continue
            style = "italic" if re.search(r"italic|oblique", fname, re.I) else "normal"
            key = (family, _weight(fname), style)
            path = os.path.join(root, fname)
            if key not in best or rank[ext] < best[key][0]:
                best[key] = (rank[ext], path)

    css, used, total = [], [], 0
    for (family, weight, style), (_r, path) in sorted(best.items()):
        size = os.path.getsize(path)
        if total + size > MAX_EMBED_BYTES:
            continue
        mime, fmt = FORMATS[os.path.splitext(path)[1].lower()]
        with open(path, "rb") as fh:
            data = base64.b64encode(fh.read()).decode()
        css.append(f'@font-face{{font-family:"{family}";font-weight:{weight};font-style:{style};'
                   f'font-display:swap;src:url(data:{mime};base64,{data}) format("{fmt}")}}')
        used.append(f"{family} {weight}{' italic' if style == 'italic' else ''} ({os.path.basename(path)})")
        total += size
    return "\n".join(css), used


def typography(brand: str = "default", font_dir: Optional[str] = None):
    """Return (head_html, font_css, embedded_files). Reports never fetch fonts over the network."""
    if brand not in BRANDS:
        raise ValueError(f"unknown brand {brand!r}; choose from {', '.join(BRANDS)}")
    b = BRANDS[brand]
    bundled = bundled_faces() if b.get("bundled") else ""
    faces, used = embed_font_dir(font_dir) if font_dir else ("", [])
    vars_css = f':root{{--font-body:{b["body"]};--font-display:{b["display"]};--font-mono:{b["mono"]}}}'
    return "", "\n".join(x for x in (bundled, faces, vars_css) if x), used
