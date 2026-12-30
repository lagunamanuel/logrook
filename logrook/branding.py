"""
Application artwork and installed-version branding.
"""

from importlib.metadata import PackageNotFoundError, version

from logrook.terminal import colorize


def get_version_label() -> str:
    """Return the application name and installed package version."""
    try:
        package_version = version("logrook")
    except PackageNotFoundError:
        package_version = "development"

    return f"LogRook v{package_version}"




def render_banner(
    *,
    large: bool = False,
    use_color: bool = False,
) -> str:
    """
    Renders the application identity using the installed package version.

    Show the rook's profile with the wordmark in help, or the perched
    bird beside the installed version during an interactive scan.

    Args:
        large (bool): Include the large ASCII wordmark.
        use_color (bool): Apply ANSI yellow to the artwork.

    Returns:
        str: Multiline application banner.
    """
    name = get_version_label()


    if large:
        profile = r"""
           _..------.._
        .-'            `-._              _                ____             _
      .'          (o)      `--..____    | |    ___   __ _|  _ \ ___   ___ | | __
    .'                  .-----------`.  | |   / _ \ / _` | |_) / _ \ / _ \| |/ /
   /               _.-'________..--''   | |__| (_) | (_| |  _ < (_) | (_) |   <
  /        __..--'    /                 |_____\___/ \__, |_| \_\___/ \___/|_|\_\
 /_.-''       `-.  .-'                              |___/
                 \/
""".strip("\n")
        artwork = colorize(profile, "yellow", enabled=use_color)
        return f"{artwork}\n\n{name}"

    bird = r"""
       .----.
      /   o  `--._
     (      .----'
    /        \
   /      .-. \
  |      / / \ \
  |      \ \  \ \
   \      \ `-.\\
    \      `-. `\\
     `-.___   `-.\\
       /  /`-.__  \
     _/__/      \  \
                 \_/
""".strip("\n").splitlines()
    lines = [colorize(line, "yellow", enabled=use_color) for line in bird]
    lines[len(lines) // 2] += f"     {name}"
    return "\n".join(lines)
