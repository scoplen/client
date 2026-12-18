#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the interface's Chinese fonts from Noto Sans SC and Noto Serif SC.

Run from the repository root after `pnpm install`, whenever
web/app/src/messages/zh-Hans.ts changes (the catalog tests fail until you do):

    pnpm fonts

The fonts are published in Unicode-range slices. Merge the Chinese catalog's
glyphs into one WOFF2 per weight, with a manifest of the characters covered.
Requires Python 3 with fontTools and brotli.
"""

import json
import tempfile
from pathlib import Path

from fontTools import subset
from fontTools.merge import Merger
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "web/ui/node_modules/@fontsource-variable"
TEXT = ROOT / "web/app/src/messages/zh-Hans.ts"
OUT = ROOT / "web/ui/src/fonts"


def parse_ranges(ranges):
    codes = set()
    for part in ranges.split(","):
        part = part.strip().removeprefix("U+")
        if "-" in part:
            start, end = part.split("-")
            codes.update(range(int(start, 16), int(end, 16) + 1))
        else:
            codes.add(int(part, 16))
    return codes


def build(face, weight, filename, wanted):
    family = f"noto-{face}-sc"
    source = SOURCE / family
    license_text = (source / "LICENSE").read_text(encoding="utf-8")
    if license_text != (OUT / "OFL.txt").read_text(encoding="utf-8"):
        raise SystemExit(f"Review the license for {family} before bundling it")
    slices = json.loads((source / "unicode.json").read_text(encoding="utf-8"))
    parts = []
    source_timestamps = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, ranges in slices.items():
            codes = parse_ranges(ranges) & wanted
            if not codes:
                continue
            key = name.strip("[]")
            font = TTFont(source / f"files/{family}-{key}-wght-normal.woff2")
            source_timestamps.append(font["head"].created)
            options = subset.Options()
            options.layout_features = ["*"]
            options.name_IDs = ["*"]
            options.notdef_outline = True
            subsetter = subset.Subsetter(options)
            subsetter.populate(unicodes=codes)
            subsetter.subset(font)
            font = instantiateVariableFont(font, {"wght": weight})
            font.flavor = None
            path = Path(tmp) / f"{key}.ttf"
            font.save(path)
            parts.append(str(path))
        merged = Merger().merge(parts)
        merged.flavor = "woff2"
        merged.recalcTimestamp = False
        merged["head"].created = min(source_timestamps)
        merged["head"].modified = min(source_timestamps)
        # Keep attribution and the full license inside the installed font.
        merged["name"].setName(license_text, 13, 3, 1, 0x409)
        covered = sorted(merged.getBestCmap())

    missing = wanted - set(covered)
    if missing:
        raise SystemExit(f"{family} lacks: " + "".join(chr(c) for c in sorted(missing)))
    output = OUT / f"{filename}.woff2"
    merged.save(output)
    (OUT / f"{filename}.json").write_text(
        json.dumps({"weight": weight, "characters": "".join(chr(c) for c in covered)}, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {output.name}: {len(covered)} characters, {output.stat().st_size // 1024} KB")


def main():
    wanted = {ord(c) for c in TEXT.read_text(encoding="utf-8") if ord(c) >= 0x2E80}
    build("serif", 600, "scoplen-serif-sc", wanted)
    build("sans", 400, "scoplen-sans-sc", wanted)
    build("sans", 600, "scoplen-sans-sc-semibold", wanted)


if __name__ == "__main__":
    main()
