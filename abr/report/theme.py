"""Brand color themes for the HTML report.

Only chrome and accents change. Severity and maturity keep the reserved status colors
(critical, serious, warning, good), so a brand green is never confused with "Level 3".

MongoDB palette: Spring Green #00ED64, Forest Green #00684A, Evergreen #023430, Slate #001E2B,
with the matching neutral grays. Text tokens were checked for WCAG AA (4.5:1) on both surfaces.
"""

MONGODB_LIGHT = {
    "--bg": "#F9FBFA", "--surface": "#FFFFFF", "--surface-2": "#F1F4F3", "--border": "#E8EDEB",
    "--text": "#001E2B", "--text-2": "#5C6C75", "--text-3": "#637279", "--accent": "#00684A",
    "--track": "#E8EDEB", "--brand-bar": "#00ED64",
    "--hero-bg": "#023430", "--hero-text": "#FFFFFF", "--hero-sub": "#C3E7CA",
}
MONGODB_DARK = {
    "--bg": "#001E2B", "--surface": "#112733", "--surface-2": "#1C2D38", "--border": "#3D4F58",
    "--text": "#E8EDEB", "--text-2": "#C1C7C6", "--text-3": "#9AA6AB", "--accent": "#00ED64",
    "--track": "#3D4F58", "--brand-bar": "#00ED64",
    "--hero-bg": "#023430", "--hero-text": "#FFFFFF", "--hero-sub": "#C3E7CA",
}

MONGODB_RULES = """
body{border-top:6px solid var(--brand-bar)}
.hero .card:first-child{background:var(--hero-bg);border-color:var(--hero-bg);color:var(--hero-text)}
.hero .card:first-child .sub{color:var(--hero-sub)}
.hero .card:first-child .big{color:var(--hero-text)}
.eyebrow{display:block;font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;
  color:var(--accent);margin-bottom:6px}
.plan h3,.card h3{color:var(--text)}
.chip[aria-pressed="true"]{background:var(--accent);border-color:var(--accent);color:var(--surface);box-shadow:none}
.chip[aria-pressed="true"] .c{color:inherit;opacity:.8}
"""


def _vars(tokens):
    return ";".join(f"{k}:{v}" for k, v in tokens.items())


def theme_css(brand: str) -> str:
    """CSS appended after the base stylesheet; empty for the default theme."""
    if brand != "mongodb":
        return ""
    light, dark = _vars(MONGODB_LIGHT), _vars(MONGODB_DARK)
    return (f":root{{{light}}}\n"
            f'@media (prefers-color-scheme: dark){{:root:not([data-theme="light"]){{color-scheme:dark;{dark}}}}}\n'
            f':root[data-theme="dark"]{{color-scheme:dark;{dark}}}\n' + MONGODB_RULES)


def eyebrow(brand: str) -> str:
    return '<span class="eyebrow">MongoDB Atlas &middot; Security posture</span>' if brand == "mongodb" else ""
