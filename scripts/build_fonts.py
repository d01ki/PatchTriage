"""Rebuild the bundled web fonts from the official Google Fonts sources.

Needed only to update them: pip install fonttools brotli, then run this script.
The product never downloads a font. Each face is one variable WOFF2 file with
Latin text, punctuation, arrows and tabular figures; other scripts use the
system fonts named in webapp/typography.css. Browsers keep these files for a
year, so give a file a new name when its content changes.
"""
import hashlib
import io
import urllib.request
from pathlib import Path

from fontTools.subset import Options, Subsetter, save_font
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

SOURCE = "https://raw.githubusercontent.com/google/fonts/main/ofl/"
OUT = Path(__file__).parents[1] / "src/patchtriage/webapp/fonts"
# file: (source path, SHA-256 of the source, axes to fix)
FONTS = {
    "Outfit": ("outfit/Outfit%5Bwght%5D.ttf",
               "fc7287273e66929776e2ba54f144fe699080bec29f61bf649d70d871468aeade", {}),
    "Inter": ("inter/Inter%5Bopsz,wght%5D.ttf",
              "29160a80ff49ddcab2c97711247e08b1fab27a484a329ce8b813d820dc559031", {"opsz": 14}),
    "JetBrainsMono": ("jetbrainsmono/JetBrainsMono%5Bwght%5D.ttf",
                      "48715a42ec242c21e9f02692891e147d022299a52e48d5e413e1a942193ffeda", {}),
}
TEXT = [*range(0x20, 0x7F), *range(0xA0, 0x180), *range(0x2010, 0x2028), *range(0x2030, 0x203B),
        0x20AC, 0x2116, 0x2122, *range(0x2190, 0x2194), 0x2197, 0x2212, 0x2248, 0x2260, 0x2264, 0x2265,
        0x25CF, 0x2713, 0xFFFD]


def fetch(path):
    with urllib.request.urlopen(SOURCE + path, timeout=60) as response:
        return response.read()


def digits_only(font):
    """Keep tabular widths to digits: a wide hyphen would pull names apart."""
    table = font["GSUB"].table if "GSUB" in font else None
    digits = {font.getBestCmap()[c] for c in range(0x30, 0x3A)}
    for record in table.FeatureList.FeatureRecord if table else ():
        if record.FeatureTag != "tnum":
            continue
        for index in record.Feature.LookupListIndex:
            for lookup in table.LookupList.Lookup[index].SubTable:
                lookup = getattr(lookup, "ExtSubTable", lookup)
                lookup.mapping = {a: b for a, b in lookup.mapping.items() if a in digits}


for name, (path, digest, axes) in FONTS.items():
    raw = fetch(path)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise SystemExit(f"{name}: the source changed; review it and update the checksum")
    font = TTFont(io.BytesIO(raw))
    if axes:
        fixed = io.BytesIO()
        instantiateVariableFont(font, axes).save(fixed)
        font = TTFont(io.BytesIO(fixed.getvalue()))
    options = Options(flavor="woff2", layout_features=["kern", "mark", "mkmk", "ccmp", "locl", "tnum", "calt"])
    if name == "JetBrainsMono":
        # Code ligatures would draw identifiers differently from how they are typed.
        options.layout_features.remove("calt")
    subset = Subsetter(options)
    # Outfit sets a middle dot with almost no space, so headings take Inter's.
    subset.populate(unicodes=[c for c in TEXT if name != "Outfit" or c != 0xB7])
    subset.subset(font)
    digits_only(font)
    save_font(font, OUT / f"{name}.woff2", options)
    (OUT / f"{name}-OFL.txt").write_bytes(fetch(path.split("/")[0] + "/OFL.txt"))
    print(name, (OUT / f"{name}.woff2").stat().st_size, "bytes")
