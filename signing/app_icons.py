import hashlib
import plistlib
import re


def inspect_app(app):
    if (app / "Info.plist").stat().st_size > 1024**2:
        raise ValueError("Oversized bundle metadata")
    info = plistlib.loads((app / "Info.plist").read_bytes())
    return describe(info, app)


def icon_names(info):
    names = []
    for key in ("CFBundleIcons", "CFBundleIcons~ipad"):
        primary = info.get(key, {}).get("CFBundlePrimaryIcon", {})
        names.extend(primary.get("CFBundleIconFiles", []))
        if primary.get("CFBundleIconName"):
            names.append(primary["CFBundleIconName"])
    names.extend(info.get("CFBundleIconFiles", []))
    if info.get("CFBundleIconFile"):
        names.append(info["CFBundleIconFile"])
    names = [
        n.removesuffix(".png") for n in names if isinstance(n, str) and "/" not in n
    ]
    return [n for n in names if n and len(n) <= 255][:64]


def describe(info, app):
    names = icon_names(info)
    resources = {}
    for path in app.iterdir():
        if path.is_file() and (
            path.name == "Assets.car"
            or any(
                re.fullmatch(
                    re.escape(n) + r"(?:@[123]x)?(?:~ipad|~iphone)?\.png", path.name
                )
                for n in names
            )
        ):
            with path.open("rb") as f:
                h = hashlib.sha256()
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            resources[path.name] = h.hexdigest()
    return {
        "name": info.get("CFBundleDisplayName", info.get("CFBundleName", "")),
        "bundle": info.get("CFBundleIdentifier", ""),
        "version": info.get(
            "CFBundleShortVersionString", info.get("CFBundleVersion", "")
        ),
        "resources": resources,
    }


def verify_icons(before, app):
    if before["resources"] != inspect_app(app)["resources"]:
        raise ValueError("Application icon resources changed during signing")


def original_png(app, meta):
    from io import BytesIO
    from PIL import Image

    for name in sorted(meta["resources"], reverse=True):
        path = app / name
        if not name.endswith(".png") or path.stat().st_size > 1024**2:
            continue
        data = path.read_bytes()
        try:
            with Image.open(BytesIO(data), formats=["PNG"]) as image:
                if image.width != image.height or image.width > 1024:
                    continue
                image.verify()
            with Image.open(BytesIO(data), formats=["PNG"]) as image:
                image.load()
            return data
        except (OSError, SyntaxError, ValueError, Image.DecompressionBombError):
            continue
