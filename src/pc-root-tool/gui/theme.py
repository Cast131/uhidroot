# SPDX-License-Identifier: GPL-2.0-only
"""Dark Material 3 Expressive-inspired theme for uhidroot GUI."""

import sys

COLORS = {
    "bg": "#0F1115",
    "surface": "#171A21",
    "surface2": "#1F2430",
    "surface3": "#262D3A",
    "surface4": "#303848",
    "border": "#2C3442",
    "text": "#E5E7EB",
    "text_strong": "#F9FAFB",
    "muted": "#9CA3AF",
    "dim": "#6B7280",
    "green": "#22C55E",
    "green_bright": "#4ADE80",
    "green_hover": "#16A34A",
    "green_text": "#052E16",
    "yellow": "#FBBF24",
    "red": "#F87171",
    "red_hover": "#EF4444",
    "red_bg": "#2A1518",
    "blue": "#60A5FA",
    "blue_soft": "#93C5FD",
    "cyan": "#22D3EE",
    "log_bg": "#0B0D11",
    "log_text": "#D1D5DB",
}

SPACING = {
    "xs": 4,
    "sm": 8,
    "md": 12,
    "lg": 16,
    "xl": 22,
}

RADIUS = {
    "card": 22,
    "button": 18,
    "small": 12,
}

APP_NAME = "uhidroot"
APP_TITLE = "uhidroot — SM-G990U3 Root Tool"
APP_VERSION = "1.0"
REPO_URL = "https://github.com/Cast131/uhidroot"


def font_family():
    if sys.platform == "darwin":
        return "Helvetica Neue"
    if sys.platform.startswith("win"):
        return "Segoe UI"
    return "DejaVu Sans"


def mono_family():
    if sys.platform == "darwin":
        return "Menlo"
    if sys.platform.startswith("win"):
        return "Consolas"
    return "DejaVu Sans Mono"


def font(size=13, weight="normal"):
    return (font_family(), size, weight)


def mono_font(size=11, weight="normal"):
    return (mono_family(), size, weight)
