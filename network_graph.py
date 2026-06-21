"""
network_graph.py
-----------------
Genere une visualisation reseau en SVG : la machine scannee au centre,
avec chaque port ouvert represente comme un noeud connecte, colore selon
sa severite. Beaucoup plus parlant a l'oral qu'un simple tableau.
"""

import math

SEVERITY_COLORS_SVG = {
    "critique": "#FF3B5C",
    "eleve": "#FF8A3B",
    "moyen": "#FFB23B",
    "faible": "#39FF88",
}


def generate_network_svg(target_ip: str, findings: list, dark: bool = True) -> str:
    """
    Construit un SVG representant la machine cible au centre et ses ports
    ouverts disposes en cercle autour, relies par des lignes. La couleur
    de chaque noeud de port reflete sa severite.

    Retourne une chaine SVG complete, prete a etre affichee avec
    st.markdown(svg, unsafe_allow_html=True) ou st.image.
    """
    width, height = 700, 500
    center_x, center_y = width // 2, height // 2
    radius_orbit = 170

    bg = "#0A0E14" if dark else "#FFFFFF"
    panel = "#11161F" if dark else "#F4F6F8"
    border = "#1C2330" if dark else "#DDE3EA"
    text_color = "#D7DEE6" if dark else "#0F172A"
    text_dim = "#6B7785" if dark else "#5B6675"
    accent = "#39FF88" if dark else "#0E8F4C"

    svg_parts = [
        f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" '
        f'style="width:100%; height:auto; background:{bg}; border-radius:8px;">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="{bg}" />',
    ]

    n = len(findings)

    # Lignes de connexion (dessinees avant les noeuds pour qu'elles soient en arriere-plan)
    for i, f in enumerate(findings):
        angle = (2 * math.pi * i / n) - math.pi / 2 if n > 0 else 0
        px = center_x + radius_orbit * math.cos(angle)
        py = center_y + radius_orbit * math.sin(angle)
        color = SEVERITY_COLORS_SVG.get(f["severity"], "#6b7280")
        svg_parts.append(
            f'<line x1="{center_x}" y1="{center_y}" x2="{px:.1f}" y2="{py:.1f}" '
            f'stroke="{color}" stroke-width="1.5" stroke-opacity="0.5" />'
        )

    # Noeud central : la machine cible
    svg_parts.append(
        f'<circle cx="{center_x}" cy="{center_y}" r="46" fill="{panel}" '
        f'stroke="{accent}" stroke-width="2" />'
    )
    svg_parts.append(
        f'<text x="{center_x}" y="{center_y - 4}" text-anchor="middle" '
        f'fill="{text_color}" font-family="JetBrains Mono, monospace" font-size="13" font-weight="700">CIBLE</text>'
    )
    svg_parts.append(
        f'<text x="{center_x}" y="{center_y + 14}" text-anchor="middle" '
        f'fill="{text_dim}" font-family="JetBrains Mono, monospace" font-size="11">{target_ip}</text>'
    )

    # Noeuds de port autour
    for i, f in enumerate(findings):
        angle = (2 * math.pi * i / n) - math.pi / 2 if n > 0 else 0
        px = center_x + radius_orbit * math.cos(angle)
        py = center_y + radius_orbit * math.sin(angle)
        color = SEVERITY_COLORS_SVG.get(f["severity"], "#6b7280")

        svg_parts.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="32" fill="{panel}" stroke="{color}" stroke-width="2.5" />')
        svg_parts.append(
            f'<text x="{px:.1f}" y="{py - 2:.1f}" text-anchor="middle" '
            f'fill="{text_color}" font-family="JetBrains Mono, monospace" font-size="13" font-weight="700">{f["port"]}</text>'
        )
        svg_parts.append(
            f'<text x="{px:.1f}" y="{py + 12:.1f}" text-anchor="middle" '
            f'fill="{text_dim}" font-family="JetBrains Mono, monospace" font-size="9">{f["service"][:10]}</text>'
        )

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)
