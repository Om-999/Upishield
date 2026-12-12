"""UPIShield Security Portal — Raycast-inspired dark-canvas threat analysis UI."""

from datetime import datetime
import html
from pathlib import Path
import sys
import tempfile
from typing import Any

import streamlit as st

# Ensure project root is on sys.path when launched via `streamlit run dashboard/app.py`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.apk_analyzer import analyze_apk
from engine.models import AnalysisResult, Finding
from engine.qr_decoder import analyze_qr_bytes
from engine.upi_analyzer import analyze_upi
from engine.url_analyzer import analyze_url

MAX_APK_BYTES = 100 * 1024 * 1024  # 100 MB

_LEVEL_THEME: dict[str, dict[str, str]] = {
    "Low risk": {
        "color": "#59d499",
        "bg": "#0d0d0d",
        "soft": "rgba(89, 212, 153, 0.15)",
        "border": "#242728",
        "badge": "SAFE · LOW RISK",
        "advice": "No obvious scam indicators were detected. Still verify the recipient before sending money.",
    },
    "Unverified": {
        "color": "#57c1ff",
        "bg": "#0d0d0d",
        "soft": "rgba(87, 193, 255, 0.15)",
        "border": "#242728",
        "badge": "UNVERIFIED · PUBLISHER UNKNOWN",
        "advice": "Publisher could not be verified. Permissions alone do not show an app is fake.",
    },
    "Suspicious": {
        "color": "#ffc533",
        "bg": "#0d0d0d",
        "soft": "rgba(255, 197, 51, 0.15)",
        "border": "#242728",
        "badge": "CAUTION · SUSPICIOUS",
        "advice": "Multiple warning signs found. Do not enter your UPI PIN, OTP, or banking details until verified.",
    },
    "High risk": {
        "color": "#ff6161",
        "bg": "#0d0d0d",
        "soft": "rgba(255, 97, 97, 0.15)",
        "border": "#242728",
        "badge": "CRITICAL · HIGH RISK",
        "advice": "Strong indicators of a scam or malware. Do NOT click, pay, approve the request, or install this app.",
    },
}

_SEVERITY_STYLE: dict[str, tuple[str, str]] = {
    "high": ("#ff6161", "rgba(255, 97, 97, 0.15)"),
    "medium": ("#ffc533", "rgba(255, 197, 51, 0.15)"),
    "low": ("#57c1ff", "rgba(87, 193, 255, 0.15)"),
}

_PORTAL_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

:root {
  --rc-primary: #ffffff;
  --rc-primary-pressed: #e8e8e8;
  --rc-on-primary: #000000;
  --rc-ink: #f4f4f6;
  --rc-body: #cdcdcd;
  --rc-charcoal: #d3d3d4;
  --rc-mute: #9c9c9d;
  --rc-ash: #6a6b6c;
  --rc-stone: #434345;
  --rc-on-dark: #ffffff;
  --rc-on-dark-mute: rgba(255, 255, 255, 0.72);
  --rc-canvas: #07080a;
  --rc-surface: #0d0d0d;
  --rc-elevated: #101111;
  --rc-card: #121212;
  --rc-button-fg: #18191a;
  --rc-hairline: #242728;
  --rc-hairline-soft: rgba(255, 255, 255, 0.08);
  --rc-hairline-strong: rgba(255, 255, 255, 0.16);
  --rc-blue: #57c1ff;
  --rc-blue-soft: rgba(87, 193, 255, 0.15);
  --rc-red: #ff6161;
  --rc-red-soft: rgba(255, 97, 97, 0.15);
  --rc-green: #59d499;
  --rc-green-soft: rgba(89, 212, 153, 0.15);
  --rc-yellow: #ffc533;
  --rc-yellow-soft: rgba(255, 197, 51, 0.15);
  --rc-stripe-start: #ff5757;
  --rc-stripe-end: #a1131a;
  --rc-ease: cubic-bezier(0.22, 1, 0.36, 1);
}

/* Global canvas & Inter ss03 typography */
html, body, [data-testid="stAppViewContainer"], [data-testid="stMain"], .stApp {
  background-color: var(--rc-canvas) !important;
  color: var(--rc-body) !important;
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, system-ui, sans-serif !important;
  font-feature-settings: "calt", "kern", "liga", "ss03" !important;
  -webkit-font-smoothing: antialiased;
}

#MainMenu,
footer,
[data-testid="stDecoration"],
[data-testid="stToolbar"],
[data-testid="stAppDeployButton"],
[data-testid="stMainMenu"] {
  visibility: hidden !important;
  display: none !important;
}

[data-testid="stHeader"] {
  background: transparent !important;
  border-bottom: none !important;
  height: 0 !important;
  min-height: 0 !important;
  overflow: visible !important;
  pointer-events: none !important;
}

[data-testid="stExpandSidebarButton"],
[data-testid="stSidebarCollapsedControl"] {
  pointer-events: auto !important;
  z-index: 100 !important;
}

.block-container {
  padding-top: 0.5rem !important;
  padding-bottom: 4rem !important;
  max-width: 1240px !important;
}

/* Sidebar surface */
[data-testid="stSidebar"] {
  background-color: var(--rc-surface) !important;
  border-right: 1px solid var(--rc-hairline) !important;
}
[data-testid="stSidebar"] * {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, system-ui, sans-serif !important;
  font-feature-settings: "calt", "kern", "liga", "ss03" !important;
}

/* Animations */
@keyframes fadeSlideUp {
  from {
    opacity: 0;
    transform: translateY(10px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

@keyframes stripeShimmer {
  0%, 100% {
    opacity: 0.86;
    transform: translate3d(0, 0, 0) skewX(-22deg);
  }
  50% {
    opacity: 1;
    transform: translate3d(10px, -4px, 0) skewX(-22deg);
  }
}

@keyframes cursorBlink {
  0%, 49% { opacity: 1; }
  50%, 100% { opacity: 0; }
}

@keyframes pulseDot {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.45; transform: scale(0.85); }
}

@keyframes barFillGrow {
  from { transform: scaleX(0); }
  to { transform: scaleX(1); }
}

@keyframes gaugeDraw {
  from { stroke-dashoffset: 210; }
}

@keyframes paletteRowCycle {
  0%, 100% { background-color: var(--rc-card); border-color: var(--rc-hairline-soft); }
  50% { background-color: rgba(255, 255, 255, 0.04); border-color: transparent; }
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
  }
}

/* Top Primary Nav Bar */
.rc-nav {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 56px;
  padding: 0 4px;
  border-bottom: 1px solid var(--rc-hairline);
  margin-bottom: 0;
  animation: fadeSlideUp 0.35s var(--rc-ease) both;
}

.rc-brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  color: var(--rc-on-dark);
  font-size: 15px;
  font-weight: 600;
  letter-spacing: 0.1px;
}

.rc-brand-mark {
  width: 26px;
  height: 26px;
  border-radius: 6px;
  background: var(--rc-card);
  border: 1px solid var(--rc-hairline-strong);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.rc-nav-links {
  display: flex;
  align-items: center;
  gap: 22px;
  font-size: 14px;
  font-weight: 500;
  color: var(--rc-mute);
}

.rc-nav-link {
  color: var(--rc-mute);
  transition: color 160ms var(--rc-ease);
}

.rc-nav-link.active {
  color: var(--rc-on-dark);
}

.rc-nav-right {
  display: flex;
  align-items: center;
  gap: 12px;
}

.rc-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 10px;
  border-radius: 9999px;
  background: var(--rc-elevated);
  border: 1px solid var(--rc-hairline);
  color: var(--rc-on-dark-mute);
  font-size: 12px;
  font-weight: 500;
  letter-spacing: 0.2px;
}

.rc-status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--rc-green);
  animation: pulseDot 2.2s ease-in-out infinite;
}

.rc-cta-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 34px;
  padding: 0 14px;
  border-radius: 8px;
  background: var(--rc-primary);
  color: var(--rc-on-primary) !important;
  font-size: 13px;
  font-weight: 500;
  letter-spacing: 0.2px;
  text-decoration: none !important;
  transition: background-color 150ms var(--rc-ease), transform 150ms var(--rc-ease);
}

.rc-cta-pill:hover {
  background: var(--rc-primary-pressed);
  transform: translateY(-1px);
}

/* Signature Hero Stripe Band (Used ONCE per page) */
.rc-hero-band {
  position: relative;
  overflow: hidden;
  background: var(--rc-canvas);
  padding: 64px 8px 56px 8px;
  border-bottom: 1px solid var(--rc-hairline);
  margin-bottom: 36px;
}

.rc-hero-stripes {
  position: absolute;
  top: -80px;
  left: 0;
  right: 0;
  height: 360px;
  pointer-events: none;
  z-index: 0;
  mask-image: linear-gradient(to bottom, rgba(0,0,0,0.95) 0%, rgba(0,0,0,0.5) 55%, transparent 100%);
  -webkit-mask-image: linear-gradient(to bottom, rgba(0,0,0,0.95) 0%, rgba(0,0,0,0.5) 55%, transparent 100%);
}

.rc-stripe {
  position: absolute;
  top: -20px;
  height: 340px;
  background: linear-gradient(180deg, var(--rc-stripe-start) 0%, var(--rc-stripe-end) 100%);
  filter: blur(26px);
  opacity: 0.38;
  transform: skewX(-22deg);
  animation: stripeShimmer 9s ease-in-out infinite;
}

.rc-stripe-1 { left: 10%; width: 120px; animation-delay: 0s; }
.rc-stripe-2 { left: 26%; width: 150px; animation-delay: -3s; opacity: 0.30; }
.rc-stripe-3 { left: 45%; width: 105px; animation-delay: -6s; opacity: 0.24; }

.rc-hero-grid {
  position: relative;
  z-index: 1;
  display: grid;
  grid-template-columns: 1.05fr 0.95fr;
  gap: 40px;
  align-items: center;
}

.rc-hero-copy {
  animation: fadeSlideUp 0.48s var(--rc-ease) 0.05s both;
}

.rc-badge-info {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 4px;
  background: var(--rc-blue-soft);
  color: var(--rc-blue);
  font-size: 12px;
  font-weight: 500;
  letter-spacing: 0.4px;
  margin-bottom: 18px;
}

.rc-display-xl {
  font-size: clamp(2.25rem, 4.1vw, 3.75rem);
  font-weight: 600;
  line-height: 1.08;
  letter-spacing: -0.015em;
  color: var(--rc-ink);
  font-feature-settings: "calt", "kern", "ss02", "ss03", "ss08";
  font-variant-ligatures: none;
  margin: 0 0 18px 0;
}

.rc-hero-sub {
  font-size: 17px;
  line-height: 1.6;
  color: var(--rc-body);
  max-width: 520px;
  margin: 0 0 26px 0;
}

.rc-hero-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.rc-btn-primary-lg {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 38px;
  padding: 0 18px;
  border-radius: 8px;
  background: var(--rc-primary);
  color: var(--rc-on-primary) !important;
  font-size: 14px;
  font-weight: 500;
  letter-spacing: 0.2px;
  text-decoration: none !important;
  transition: background-color 150ms var(--rc-ease), transform 150ms var(--rc-ease);
}

.rc-btn-primary-lg:hover {
  background: var(--rc-primary-pressed);
  transform: translateY(-1px);
}

.rc-btn-tertiary-lg {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 38px;
  padding: 0 16px;
  border-radius: 8px;
  background: var(--rc-elevated);
  border: 1px solid var(--rc-hairline);
  color: var(--rc-on-dark) !important;
  font-size: 14px;
  font-weight: 500;
  letter-spacing: 0.2px;
  text-decoration: none !important;
  transition: border-color 150ms var(--rc-ease), background-color 150ms var(--rc-ease);
}

.rc-btn-tertiary-lg:hover {
  border-color: var(--rc-hairline-strong);
  background: var(--rc-card);
}

.rc-shortcut-hint {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--rc-mute);
  font-size: 13px;
  margin-left: 4px;
}

.rc-keycap {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  height: 20px;
  padding: 1px 6px;
  border-radius: 4px;
  background: linear-gradient(180deg, #121212 0%, #0d0d0d 100%);
  border: 1px solid var(--rc-hairline);
  color: var(--rc-body);
  font-size: 12px;
  font-weight: 500;
  line-height: 1;
}

/* Command Palette Hero Mockup */
.rc-palette-card {
  background: var(--rc-surface);
  border: 1px solid var(--rc-hairline);
  border-radius: 16px;
  overflow: hidden;
  animation: fadeSlideUp 0.58s var(--rc-ease) 0.14s both;
}

.rc-palette-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  border-bottom: 1px solid var(--rc-hairline);
  background: var(--rc-surface);
}

.rc-traffic-dots {
  display: flex;
  align-items: center;
  gap: 6px;
}

.rc-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--rc-hairline-strong);
}

.rc-palette-search {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--rc-hairline);
  color: var(--rc-on-dark);
  font-size: 15px;
}

.rc-cursor {
  display: inline-block;
  width: 2px;
  height: 16px;
  background: var(--rc-on-dark);
  animation: cursorBlink 1.1s steps(1) infinite;
}

.rc-palette-body {
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.rc-palette-section-lbl {
  padding: 4px 10px 4px 10px;
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.4px;
  text-transform: uppercase;
  color: var(--rc-ash);
}

.rc-palette-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 10px;
  border-radius: 6px;
  border: 1px solid transparent;
  transition: background-color 160ms var(--rc-ease), border-color 160ms var(--rc-ease);
}

.rc-palette-row:hover {
  background: var(--rc-card);
  border-color: var(--rc-hairline-soft);
}

.rc-palette-row.is-active {
  background: var(--rc-card);
  border-color: var(--rc-hairline);
}

.rc-palette-row-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.rc-app-tile-sm {
  width: 30px;
  height: 30px;
  border-radius: 7px;
  background: var(--rc-card);
  border: 1px solid var(--rc-hairline);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.rc-row-title {
  color: var(--rc-on-dark);
  font-size: 14px;
  font-weight: 500;
}

.rc-row-meta {
  color: var(--rc-mute);
  font-size: 12px;
  margin-left: 8px;
}

.rc-palette-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 9px 14px;
  border-top: 1px solid var(--rc-hairline);
  background: var(--rc-elevated);
  font-size: 12px;
  color: var(--rc-mute);
}

/* Section Heading */
.rc-section-head {
  margin: 0 0 20px 0;
  animation: fadeSlideUp 0.4s var(--rc-ease) both;
}

.rc-display-lg {
  font-size: clamp(1.65rem, 2.6vw, 2.35rem);
  font-weight: 500;
  line-height: 1.2;
  letter-spacing: 0.2px;
  color: var(--rc-ink);
  margin: 0 0 6px 0;
}

.rc-section-sub {
  font-size: 15px;
  color: var(--rc-mute);
  margin: 0;
}

/* Streamlit Tabs -> Raycast Pill Tab Strip */
[data-baseweb="tab-list"] {
  gap: 6px !important;
  background: var(--rc-surface) !important;
  border: 1px solid var(--rc-hairline) !important;
  border-radius: 9999px !important;
  padding: 4px !important;
  width: fit-content !important;
  margin-bottom: 18px !important;
}

[data-baseweb="tab"] {
  height: 32px !important;
  padding: 4px 14px !important;
  border-radius: 9999px !important;
  color: var(--rc-body) !important;
  font-size: 13px !important;
  font-weight: 500 !important;
  background: transparent !important;
  border: none !important;
  transition: background-color 160ms var(--rc-ease), color 160ms var(--rc-ease) !important;
}

[data-baseweb="tab"]:hover {
  color: var(--rc-on-dark) !important;
}

[data-baseweb="tab"][aria-selected="true"] {
  background: var(--rc-elevated) !important;
  color: var(--rc-on-dark) !important;
  border: 1px solid var(--rc-hairline) !important;
}

[data-baseweb="tab-highlight"], [data-baseweb="tab-border"] {
  display: none !important;
}

/* Streamlit Inputs -> Raycast text-input */
[data-baseweb="input"] > div,
.stTextInput > div > div {
  background-color: var(--rc-elevated) !important;
  border: 1px solid var(--rc-hairline) !important;
  border-radius: 8px !important;
  color: var(--rc-on-dark) !important;
  min-height: 40px !important;
  transition: border-color 150ms var(--rc-ease) !important;
}

[data-baseweb="input"] > div:focus-within,
.stTextInput > div > div:focus-within {
  border-color: var(--rc-hairline-strong) !important;
  box-shadow: none !important;
}

.stTextInput input {
  color: var(--rc-on-dark) !important;
  font-size: 15px !important;
}

.stTextInput input::placeholder {
  color: var(--rc-ash) !important;
}

/* Streamlit Buttons -> Raycast White Primary Pill & Tertiary */
button[kind="primary"] {
  background-color: var(--rc-primary) !important;
  color: var(--rc-on-primary) !important;
  border: none !important;
  border-radius: 8px !important;
  height: 40px !important;
  padding: 8px 16px !important;
  font-size: 14px !important;
  font-weight: 500 !important;
  letter-spacing: 0.2px !important;
  transition: background-color 150ms var(--rc-ease), transform 150ms var(--rc-ease) !important;
}

button[kind="primary"]:hover {
  background-color: var(--rc-primary-pressed) !important;
  transform: translateY(-1px);
}

button[kind="primary"]:active {
  background-color: var(--rc-primary-pressed) !important;
  transform: translateY(0);
}

button[kind="secondary"] {
  background-color: var(--rc-elevated) !important;
  color: var(--rc-on-dark) !important;
  border: 1px solid var(--rc-hairline) !important;
  border-radius: 8px !important;
  font-size: 13px !important;
  font-weight: 500 !important;
  transition: border-color 150ms var(--rc-ease), background-color 150ms var(--rc-ease) !important;
}

button[kind="secondary"]:hover {
  background-color: var(--rc-card) !important;
  border-color: var(--rc-hairline-strong) !important;
}

/* File Uploader & Expander */
[data-testid="stFileUploaderDropzone"] {
  background-color: var(--rc-surface) !important;
  border: 1px dashed var(--rc-hairline-strong) !important;
  border-radius: 10px !important;
}

[data-testid="stExpander"] {
  background-color: var(--rc-surface) !important;
  border: 1px solid var(--rc-hairline) !important;
  border-radius: 10px !important;
}

/* KPI, Verdict, Panels & Findings */
.kpi-card {
  border: 1px solid var(--rc-hairline);
  border-radius: 10px;
  padding: 16px 18px;
  background: var(--rc-surface);
  min-height: 86px;
  animation: fadeSlideUp 0.35s var(--rc-ease) both;
  transition: border-color 160ms var(--rc-ease), background-color 160ms var(--rc-ease);
}

.kpi-card:hover {
  border-color: var(--rc-hairline-strong);
  background: var(--rc-elevated);
}

.kpi-label {
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.4px;
  color: var(--rc-mute);
  font-weight: 500;
  white-space: nowrap;
}

.kpi-value {
  font-size: clamp(1.1rem, 1.45vw, 1.45rem);
  font-weight: 600;
  margin-top: 6px;
  white-space: nowrap;
}

.verdict-box {
  border-radius: 10px;
  padding: 20px 22px;
  margin-bottom: 16px;
  background: var(--rc-surface);
  border: 1px solid var(--rc-hairline);
  animation: fadeSlideUp 0.4s var(--rc-ease) 0.05s both;
}

.verdict-chip {
  display: inline-block;
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.5px;
  padding: 3px 8px;
  border-radius: 4px;
  margin-bottom: 10px;
}

.advice-banner {
  margin-top: 12px;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--rc-elevated);
  border: 1px solid var(--rc-hairline);
  font-size: 14px;
  color: var(--rc-body);
}

.panel-card {
  border: 1px solid var(--rc-hairline);
  border-radius: 10px;
  padding: 20px;
  background: var(--rc-surface);
  margin-bottom: 14px;
  animation: fadeSlideUp 0.4s var(--rc-ease) 0.08s both;
}

.panel-title {
  font-size: 12px;
  font-weight: 500;
  text-transform: uppercase;
  letter-spacing: 0.4px;
  color: var(--rc-mute);
  margin-bottom: 12px;
}

.finding-item {
  border: 1px solid var(--rc-hairline);
  border-radius: 8px;
  padding: 14px 16px;
  margin-bottom: 10px;
  background: var(--rc-surface);
  transition: border-color 150ms var(--rc-ease), background-color 150ms var(--rc-ease);
  animation: fadeSlideUp 0.35s var(--rc-ease) both;
}

.finding-item:hover {
  border-color: var(--rc-hairline-strong);
  background: var(--rc-elevated);
}

.finding-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 6px;
}

.finding-name {
  font-weight: 500;
  font-size: 15px;
  color: var(--rc-on-dark);
}

.sev-pill {
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.3px;
  padding: 2px 8px;
  border-radius: 4px;
  white-space: nowrap;
}

.meta-row {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding: 7px 0;
  border-bottom: 1px solid var(--rc-hairline-soft);
  font-size: 13px;
}

.meta-row:last-child {
  border-bottom: none;
}

.meta-k {
  color: var(--rc-mute);
  font-weight: 500;
}

.meta-v {
  color: var(--rc-ink);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  text-align: right;
  overflow-wrap: break-word;
  word-break: normal;
  max-width: 62%;
}

.bar-track {
  width: 100%;
  height: 6px;
  border-radius: 9999px;
  background: var(--rc-card);
  overflow: hidden;
  margin-top: 5px;
}

.bar-fill {
  height: 100%;
  border-radius: 9999px;
  transform-origin: left center;
  animation: barFillGrow 0.6s var(--rc-ease) both;
}

.perm-chip {
  display: inline-block;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  padding: 3px 8px;
  margin: 3px;
  border-radius: 4px;
  background: var(--rc-red-soft);
  border: 1px solid rgba(255, 97, 97, 0.3);
  color: var(--rc-red);
}

.history-item {
  border: 1px solid var(--rc-hairline);
  border-radius: 8px;
  padding: 8px 10px;
  margin-bottom: 8px;
  font-size: 12px;
  background: var(--rc-elevated);
}

/* Feature Cards Section (96px rhythm) */
.rc-feature-section {
  margin-top: 64px;
  padding-top: 48px;
  border-top: 1px solid var(--rc-hairline);
}

.rc-feature-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
  margin-top: 24px;
}

.rc-feature-card {
  background: var(--rc-surface);
  border: 1px solid var(--rc-hairline);
  border-radius: 10px;
  padding: 24px;
  transition: border-color 180ms var(--rc-ease), background-color 180ms var(--rc-ease);
}

.rc-feature-card.elevated {
  background: var(--rc-elevated);
}

.rc-feature-card:hover {
  border-color: var(--rc-hairline-strong);
}

.rc-app-tile-lg {
  width: 48px;
  height: 48px;
  border-radius: 8px;
  background: var(--rc-card);
  border: 1px solid var(--rc-hairline);
  display: flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 18px;
}

.rc-feature-title {
  color: var(--rc-ink);
  font-size: 18px;
  font-weight: 500;
  letter-spacing: 0.2px;
  margin: 0 0 8px 0;
}

.rc-feature-desc {
  color: var(--rc-mute);
  font-size: 14px;
  line-height: 1.6;
  margin: 0;
}

/* Footer Section with subtle red stripe echo */
.rc-footer {
  position: relative;
  overflow: hidden;
  margin-top: 72px;
  padding: 48px 8px 24px 8px;
  border-top: 1px solid var(--rc-hairline);
  color: var(--rc-mute);
  font-size: 13px;
}

.rc-footer-echo {
  position: absolute;
  top: -18px;
  left: 18%;
  width: 240px;
  height: 36px;
  background: linear-gradient(90deg, var(--rc-stripe-start), var(--rc-stripe-end));
  filter: blur(28px);
  opacity: 0.16;
  pointer-events: none;
}

.rc-footer-grid {
  position: relative;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}

@media (max-width: 960px) {
  .rc-hero-grid {
    grid-template-columns: 1fr;
    gap: 28px;
  }
  .rc-feature-grid {
    grid-template-columns: 1fr;
  }
  .rc-nav-links {
    display: none;
  }
}
</style>
"""


def _init_session_state() -> None:
    if "scan_history" not in st.session_state:
        st.session_state.scan_history = []
    if "url_input" not in st.session_state:
        st.session_state.url_input = ""
    if "upi_input" not in st.session_state:
        st.session_state.upi_input = ""


def _record_history(result: AnalysisResult) -> None:
    entry = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "type": result.target_type.upper(),
        "target": result.target[:38] + ("..." if len(result.target) > 38 else ""),
        "score": result.score,
        "level": result.level,
    }
    st.session_state.scan_history.insert(0, entry)
    st.session_state.scan_history = st.session_state.scan_history[:8]


def _render_risk_gauge_svg(score: int, color: str) -> str:
    clamped = max(0, min(100, score))
    radius = 66
    circumference = 3.14159265 * radius
    filled = circumference * (clamped / 100.0)
    return (
        '<div style="display:flex;justify-content:center;align-items:center;padding:4px 0;">'
        '<svg width="210" height="126" viewBox="0 0 210 126">'
        '<path d="M 39 102 A 66 66 0 0 1 171 102" fill="none" stroke="#242728" stroke-width="12" stroke-linecap="round"/>'
        f'<path d="M 39 102 A 66 66 0 0 1 171 102" fill="none" stroke="{color}" stroke-width="12" stroke-linecap="round" '
        f'stroke-dasharray="{filled:.1f} {circumference:.1f}" style="animation: gaugeDraw 0.7s cubic-bezier(0.22,1,0.36,1) both;"/>'
        f'<text x="105" y="82" text-anchor="middle" font-size="32" font-weight="600" fill="{color}">{clamped}</text>'
        '<text x="105" y="102" text-anchor="middle" font-size="11" font-weight="500" fill="#9c9c9d">RISK SCORE / 100</text>'
        '<text x="34" y="120" text-anchor="middle" font-size="10" fill="#6a6b6c">0</text>'
        '<text x="105" y="24" text-anchor="middle" font-size="10" fill="#6a6b6c">50</text>'
        '<text x="176" y="120" text-anchor="middle" font-size="10" fill="#6a6b6c">100</text>'
        "</svg>"
        "</div>"
    )


def _render_score_breakdown(findings: list[Finding]) -> None:
    scored = [f for f in findings if f.points > 0]
    if not scored:
        st.markdown(
            '<div class="panel-card"><div class="panel-title">Score Breakdown</div>'
            '<div style="font-size:13px;color:#9c9c9d;">No risk points contributed.</div></div>',
            unsafe_allow_html=True,
        )
        return

    bars_html = []
    for f in scored:
        color, _ = _SEVERITY_STYLE.get(f.severity, ("#57c1ff", ""))
        pct = min(100, int((f.points / 50) * 100))
        bars_html.append(
            '<div style="margin-bottom:10px;">'
            '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:13px;">'
            '<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#cdcdcd;">'
            f'<b style="color:#f4f4f6;font-weight:500;">{html.escape(f.rule_id)}</b> · {html.escape(f.title)}</span>'
            f'<span style="color:{color};font-weight:500;white-space:nowrap;">+{f.points} pts</span>'
            "</div>"
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{color};"></div></div>'
            "</div>"
        )

    st.markdown(
        f'<div class="panel-card"><div class="panel-title">Score Breakdown</div>{"".join(bars_html)}</div>',
        unsafe_allow_html=True,
    )


def _render_finding_card(finding: Finding) -> None:
    color, bg = _SEVERITY_STYLE.get(
        finding.severity, ("#9c9c9d", "rgba(156, 156, 157, 0.15)")
    )
    points_text = f"+{finding.points} pts" if finding.points > 0 else "Info (0 pts)"
    st.markdown(
        f'<div class="finding-item" style="border-left: 3px solid {color};">'
        '<div class="finding-top">'
        f'<span class="finding-name">[{html.escape(finding.rule_id)}] {html.escape(finding.title)}</span>'
        f'<span class="sev-pill" style="color:{color};background:{bg};">{finding.severity.upper()} · {points_text}</span>'
        "</div>"
        f'<div style="font-size:14px;color:#cdcdcd;line-height:1.55;">{html.escape(finding.explanation)}</div>'
        "</div>",
        unsafe_allow_html=True,
    )


def _render_metadata_panel(result: AnalysisResult) -> None:
    d: dict[str, Any] = result.details
    rows: list[tuple[str, str]] = []

    if result.target_type == "url":
        rows = [
            ("Hostname", str(d.get("hostname") or "—")),
            ("Registered Domain", str(d.get("registered_domain") or "—")),
            ("Protocol", str(d.get("scheme") or "—").upper()),
            ("Redirect Hops", str(d.get("redirect_count", 0))),
            ("Final URL", str(d.get("resolved_url") or "—")),
        ]
    elif result.target_type == "upi":
        amt = d.get("amount")
        amt_str = f"₹{amt:,.2f}" if isinstance(amt, (int, float)) else "Not specified"
        rows = [
            ("Payee Name", str(d.get("pn") or "—")),
            ("UPI ID (VPA)", str(d.get("pa") or "—")),
            ("PSP Provider", str(d.get("psp") or "Unknown")),
            ("Amount", amt_str),
            ("Currency", str(d.get("cu") or "INR")),
            ("Note", str(d.get("tn") or "—")),
        ]
    elif result.target_type == "apk":
        perms = d.get("permissions") or []
        cert = d.get("signing_cert_sha256") or "None"
        file_sha = d.get("file_sha256") or "—"
        rows = [
            ("App Label", str(d.get("app_label") or "—")),
            ("Package ID", str(d.get("package_name") or "—")),
            ("Version", str(d.get("version") or "—")),
            ("Permissions", f"{len(perms)} declared"),
            ("File SHA-256", f"{file_sha[:20]}..." if len(file_sha) > 20 else file_sha),
            ("Cert SHA-256", f"{cert[:20]}..." if len(cert) > 20 else cert),
        ]
    else:
        rows = [
            ("Routed To", str(d.get("routed_to") or "unknown")),
            ("Payload", str(d.get("qr_payload") or result.target)),
        ]

    html_rows = "".join(
        f'<div class="meta-row"><span class="meta-k">{html.escape(k)}</span>'
        f'<span class="meta-v">{html.escape(v)}</span></div>'
        for k, v in rows
    )
    st.markdown(
        f'<div class="panel-card"><div class="panel-title">Extracted Intelligence</div>{html_rows}</div>',
        unsafe_allow_html=True,
    )

    if result.target_type == "apk" and d.get("permissions"):
        high_risk_perms = [
            p
            for p in d["permissions"]
            if any(k in p for k in ("SMS", "ALERT_WINDOW", "INSTALL_PACKAGES", "CONTACTS", "CALL_LOG"))
        ]
        if high_risk_perms:
            chips = "".join(
                f'<span class="perm-chip">{html.escape(p.split(".")[-1])}</span>'
                for p in high_risk_perms
            )
            st.markdown(
                f'<div class="panel-card"><div class="panel-title">Sensitive Permissions Highlight</div>{chips}</div>',
                unsafe_allow_html=True,
            )


def render_result(result: AnalysisResult) -> None:
    """Render an executive security report for an AnalysisResult."""
    theme = _LEVEL_THEME.get(result.level, _LEVEL_THEME["Suspicious"])
    flagged_count = sum(1 for f in result.findings if f.points > 0)

    k1, k2, k3, k4 = st.columns(4)
    kpis = [
        (k1, "Risk Score", f"{result.score} / 100", theme["color"]),
        (k2, "Threat Level", result.level, theme["color"]),
        (k3, "Warning Signs", str(flagged_count), "#f4f4f6"),
        (k4, "Analyzer", result.target_type.upper(), "#57c1ff"),
    ]
    for col, label, val, val_color in kpis:
        with col:
            st.markdown(
                f'<div class="kpi-card">'
                f'<div class="kpi-label">{label}</div>'
                f'<div class="kpi-value" style="color:{val_color};">{html.escape(val)}</div>'
                f"</div>",
                unsafe_allow_html=True,
            )

    st.write("")
    left_col, right_col = st.columns([1.45, 1.15], gap="large")

    with left_col:
        st.markdown(
            f'<div class="verdict-box" style="border-left:4px solid {theme["color"]};">'
            f'<div class="verdict-chip" style="color:{theme["color"]};background:{theme["soft"]};">{theme["badge"]}</div>'
            f'<div style="font-size:17px;font-weight:500;color:#f4f4f6;">{html.escape(result.summary)}</div>'
            f'<div class="advice-banner">{html.escape(theme["advice"])}</div>'
            "</div>",
            unsafe_allow_html=True,
        )

        st.markdown("#### Detection Findings")
        if not result.findings:
            st.success("All static checks passed with zero warning signs.")
        else:
            for finding in result.findings:
                _render_finding_card(finding)

    with right_col:
        st.markdown(
            f'<div class="panel-card"><div class="panel-title">Risk Meter</div>{_render_risk_gauge_svg(result.score, theme["color"])}</div>',
            unsafe_allow_html=True,
        )
        _render_score_breakdown(result.findings)
        _render_metadata_panel(result)

        with st.expander("Inspect Raw JSON Output"):
            st.json(result.details)


def _render_history_list(container: Any) -> None:
    with container.container():
        hist_col1, hist_col2 = st.columns([2, 1])
        with hist_col1:
            st.markdown("### Recent Scans")
        with hist_col2:
            if st.session_state.scan_history and st.button("Clear", use_container_width=True):
                st.session_state.scan_history = []
                st.rerun()

        if not st.session_state.scan_history:
            st.caption("No scans run yet.")
        else:
            for item in st.session_state.scan_history:
                color = _LEVEL_THEME.get(item["level"], _LEVEL_THEME["Suspicious"])["color"]
                st.markdown(
                    '<div class="history-item">'
                    '<div style="display:flex;justify-content:space-between;">'
                    f'<span style="color:#f4f4f6;"><b>{item["type"]}</b> · {item["time"]}</span>'
                    f'<span style="color:{color};font-weight:600;">{item["score"]}/100</span>'
                    "</div>"
                    f'<div style="font-family:monospace;font-size:11px;color:#9c9c9d;margin-top:3px;">{html.escape(item["target"])}</div>'
                    "</div>",
                    unsafe_allow_html=True,
                )


def _render_sidebar() -> Any:
    with st.sidebar:
        st.markdown("## UPIShield")
        st.caption("Static Threat Intelligence · India UPI & Mobile Security")

        st.markdown(
            '<div class="panel-card">'
            '<div class="panel-title">Risk Thresholds</div>'
            '<div style="font-size:13px;line-height:1.75;color:#cdcdcd;">'
            '<span style="color:#59d499;font-weight:600;">● 0–29</span> Low risk<br>'
            '<span style="color:#ffc533;font-weight:600;">● 30–59</span> Suspicious<br>'
            '<span style="color:#ff6161;font-weight:600;">● 60–100</span> High risk'
            "</div>"
            "</div>",
            unsafe_allow_html=True,
        )

        st.markdown("### Quick Test Presets")
        if st.button("Load Phishing Link", use_container_width=True):
            st.session_state.url_input = "http://hdfcbank-kyc.xyz/verify"
        if st.button("Load Official Link", use_container_width=True):
            st.session_state.url_input = "https://www.npci.org.in/what-we-do/upi/product-overview"
        if st.button("Load Scam UPI Request", use_container_width=True):
            st.session_state.upi_input = (
                "upi://pay?pa=9876543210@ybl&pn=SBI%20Refund&am=15000&cu=INR&tn=Urgent%20KYC%20refund"
            )
        if st.button("Load Safe UPI Request", use_container_width=True):
            st.session_state.upi_input = (
                "upi://pay?pa=chaisutta@okaxis&pn=Chai%20Point&am=45&cu=INR&tn=Tea"
            )

        st.divider()
        return st.empty()


def _render_hero_and_nav() -> None:
    nav_html = (
        '<div class="rc-nav">'
        '<div class="rc-brand">'
        '<span class="rc-brand-mark">'
        '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        "</svg>"
        "</span>"
        "<span>UPIShield</span>"
        "</div>"
        '<div class="rc-nav-links">'
        '<span class="rc-nav-link active">Scanner</span>'
        '<span class="rc-nav-link">UPI &amp; QR</span>'
        '<span class="rc-nav-link">APK Static</span>'
        '<span class="rc-nav-link">Rule Matrix</span>'
        "</div>"
        '<div class="rc-nav-right">'
        '<span class="rc-status-pill"><span class="rc-status-dot"></span>30 Rules Active</span>'
        '<a class="rc-cta-pill" href="#scanner-workspace">Start Scan</a>'
        "</div>"
        "</div>"
    )
    st.markdown(nav_html, unsafe_allow_html=True)

    hero_html = (
        '<div class="rc-hero-band">'
        '<div class="rc-hero-stripes">'
        '<div class="rc-stripe rc-stripe-1"></div>'
        '<div class="rc-stripe rc-stripe-2"></div>'
        '<div class="rc-stripe rc-stripe-3"></div>'
        "</div>"
        '<div class="rc-hero-grid">'
        '<div class="rc-hero-copy">'
        '<div class="rc-badge-info">Zero Execution · Deterministic Engine</div>'
        '<h1 class="rc-display-xl">Stop UPI &amp; APK scams before you tap.</h1>'
        '<p class="rc-hero-sub">'
        "Real-time static security inspection for phishing links, UPI collect and QR requests, "
        "and malicious Android banking APKs — engineered with explainable rule weights."
        "</p>"
        '<div class="rc-hero-actions">'
        '<a class="rc-btn-primary-lg" href="#scanner-workspace">Launch Scanner</a>'
        '<a class="rc-btn-tertiary-lg" href="#capabilities">Explore 30 Rules</a>'
        '<span class="rc-shortcut-hint"><span class="rc-keycap">⌘</span><span class="rc-keycap">K</span><span>to inspect</span></span>'
        "</div>"
        "</div>"
        '<div class="rc-palette-card">'
        '<div class="rc-palette-top">'
        '<div class="rc-traffic-dots"><span class="rc-dot"></span><span class="rc-dot"></span><span class="rc-dot"></span></div>'
        '<span style="font-size:12px;color:#9c9c9d;">upishield-engine · v1.0</span>'
        "</div>"
        '<div class="rc-palette-search">'
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#9c9c9d" stroke-width="2">'
        '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>'
        "</svg>"
        '<span style="color:#cdcdcd;">hdfcbank-kyc.xyz/verify</span>'
        '<span class="rc-cursor"></span>'
        "</div>"
        '<div class="rc-palette-body">'
        '<div class="rc-palette-section-lbl">Active Analyzers</div>'
        '<div class="rc-palette-row is-active">'
        '<div class="rc-palette-row-left">'
        '<span class="rc-app-tile-sm">'
        '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#ffc533" stroke-width="2">'
        '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>'
        '<path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>'
        "</svg>"
        "</span>"
        '<div><span class="rc-row-title">URL Phishing Inspector</span><span class="rc-row-meta">URL-01..11</span></div>'
        "</div>"
        '<span class="rc-keycap">⌘ 1</span>'
        "</div>"
        '<div class="rc-palette-row">'
        '<div class="rc-palette-row-left">'
        '<span class="rc-app-tile-sm">'
        '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#59d499" stroke-width="2">'
        '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/>'
        '<rect x="3" y="14" width="7" height="7"/><path d="M14 14h7v7h-7z"/>'
        "</svg>"
        "</span>"
        '<div><span class="rc-row-title">UPI &amp; QR Payload Decoder</span><span class="rc-row-meta">UPI-00..07</span></div>'
        "</div>"
        '<span class="rc-keycap">⌘ 2</span>'
        "</div>"
        '<div class="rc-palette-row">'
        '<div class="rc-palette-row-left">'
        '<span class="rc-app-tile-sm">'
        '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#ff6161" stroke-width="2">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        "</svg>"
        "</span>"
        '<div><span class="rc-row-title">Android APK Static Analyzer</span><span class="rc-row-meta">APK-01..12</span></div>'
        "</div>"
        '<span class="rc-keycap">⌘ 3</span>'
        "</div>"
        '<div class="rc-palette-row">'
        '<div class="rc-palette-row-left">'
        '<span class="rc-app-tile-sm">'
        '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#57c1ff" stroke-width="2">'
        '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>'
        "</svg>"
        "</span>"
        '<div><span class="rc-row-title">Explainable Risk Scoring</span><span class="rc-row-meta">0–100 Scale</span></div>'
        "</div>"
        '<span class="rc-keycap">⌘ 4</span>'
        "</div>"
        "</div>"
        '<div class="rc-palette-footer">'
        '<span>Static verification · No execution</span>'
        '<span><span class="rc-keycap">⏎</span> Run check</span>'
        "</div>"
        "</div>"
        "</div>"
        "</div>"
    )
    st.markdown(hero_html, unsafe_allow_html=True)


def _render_capabilities_and_footer() -> None:
    st.markdown(
        '<div id="capabilities" class="rc-feature-section">'
        '<div class="rc-section-head">'
        '<h2 class="rc-display-lg">Built for payment-surface defense</h2>'
        '<p class="rc-section-sub">Every verdict is deterministic, explainable, and backed by transparent rule weights.</p>'
        "</div>"
        '<div class="rc-feature-grid">'
        '<div class="rc-feature-card">'
        '<div class="rc-app-tile-lg">'
        '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#ffc533" stroke-width="2">'
        '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>'
        '<path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>'
        "</svg>"
        "</div>"
        '<h3 class="rc-feature-title">Lookalike &amp; Redirect Intel</h3>'
        '<p class="rc-feature-desc">Detects IDN homographs, newly registered domains, raw IP hosts, and multi-hop shorteners before a browser opens.</p>'
        "</div>"
        '<div class="rc-feature-card elevated">'
        '<div class="rc-app-tile-lg">'
        '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#59d499" stroke-width="2">'
        '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/>'
        '<rect x="3" y="14" width="7" height="7"/><path d="M14 14h7v7h-7z"/>'
        "</svg>"
        "</div>"
        '<h3 class="rc-feature-title">UPI &amp; QR Verification</h3>'
        '<p class="rc-feature-desc">Decodes payment QR images, validates PSP handles, and flags brand-impersonating VPAs with urgency notes.</p>'
        "</div>"
        '<div class="rc-feature-card">'
        '<div class="rc-app-tile-lg">'
        '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#ff6161" stroke-width="2">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        "</svg>"
        "</div>"
        '<h3 class="rc-feature-title">Zero-Execution APK Audit</h3>'
        '<p class="rc-feature-desc">Inspects Android manifests, signing certificates, SMS/Accessibility abuse, and embedded C2 endpoints statically.</p>'
        "</div>"
        "</div>"
        "</div>"
        '<div class="rc-footer">'
        '<div class="rc-footer-echo"></div>'
        '<div class="rc-footer-grid">'
        '<div><span style="color:#f4f4f6;font-weight:500;">UPIShield</span> · Static Threat Analysis Portal</div>'
        "<div>30 Deterministic Rules · Zero APK Execution · India UPI Security</div>"
        "</div>"
        "</div>",
        unsafe_allow_html=True,
    )


def _render_rule_matrix_tab() -> None:
    st.markdown("#### Static Detection Engine Coverage")
    st.caption(
        "Every verdict is deterministic, explainable, and backed by transparent rule weights."
    )
    c1, c2, c3 = st.columns(3, gap="medium")
    with c1:
        st.markdown("**URL Rules (`URL-01` – `URL-11`)**")
        st.markdown(
            "- `URL-01` Lookalike brand domain (+35)\n"
            "- `URL-02` Brand name on unofficial host/path (+25)\n"
            "- `URL-03` Punycode / IDN homograph (+30)\n"
            "- `URL-04` URL shortener + destination check (+10)\n"
            "- `URL-05` Raw IP address host (+25)\n"
            "- `URL-06` Suspicious TLD (+10)\n"
            "- `URL-07` Scam/urgency keywords (+10)\n"
            "- `URL-08` Missing HTTPS (+10)\n"
            "- `URL-09` Domain age < 30 days (+25)\n"
            "- `URL-10` > 3 redirects (+10)\n"
            "- `URL-11` Direct `.apk` download (+25)"
        )
    with c2:
        st.markdown("**UPI & QR Rules (`UPI-00` – `UPI-07`)**")
        st.markdown(
            "- `UPI-00` PIN/QR safety reminder (0)\n"
            "- `UPI-01` Malformed or missing VPA (+20)\n"
            "- `UPI-02` Unknown PSP handle (+15)\n"
            "- `UPI-03` Brand/authority name + personal VPA (+30)\n"
            "- `UPI-04` Pre-filled amount + urgency note (+20)\n"
            "- `UPI-05` High amount ≥ ₹10,000 (+10)\n"
            "- `UPI-06` Embedded URL analysis (merged)\n"
            "- `UPI-07` Non-INR currency (+15)"
        )
    with c3:
        st.markdown("**APK Rules (`APK-01` – `APK-12`)**")
        st.markdown(
            "- `APK-01` Brand label + unofficial package (+35)\n"
            "- `APK-02` Official package + cert mismatch (+50)\n"
            "- `APK-03` SMS read/receive/send permissions (+15)\n"
            "- `APK-04` Accessibility Service (+20)\n"
            "- `APK-05` Device Admin receiver (+15)\n"
            "- `APK-06` Screen overlay permission (+10)\n"
            "- `APK-07` Install packages permission (+8)\n"
            "- `APK-08` Contacts / call log access (+8)\n"
            "- `APK-09` Telegram bot / IP / HTTP strings (+15)\n"
            "- `APK-10` Debug cert or unsigned APK (+10)\n"
            "- `APK-11` ≥ 6 dangerous permissions (+10)\n"
            "- `APK-12` Optional VirusTotal hash lookup (+30)"
        )


def main() -> None:
    """Run the UPIShield Streamlit security portal."""
    st.set_page_config(
        page_title="UPIShield Security Portal",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _init_session_state()
    st.markdown(_PORTAL_CSS, unsafe_allow_html=True)
    history_placeholder = _render_sidebar()

    _render_hero_and_nav()

    st.markdown(
        '<div id="scanner-workspace" class="rc-section-head">'
        '<h2 class="rc-display-lg">Inspect a target</h2>'
        '<p class="rc-section-sub">Select a surface below or load a preset from the sidebar.</p>'
        "</div>",
        unsafe_allow_html=True,
    )

    tab_link, tab_upi_qr, tab_apk, tab_rules = st.tabs(
        [
            "Link Scanner",
            "UPI & QR Inspector",
            "APK Static Analyzer",
            "Rule Engine",
        ]
    )

    with tab_link:
        col_in, col_btn = st.columns([4, 1], vertical_alignment="bottom")
        with col_in:
            url_input = st.text_input(
                "Target URL",
                key="url_input",
                placeholder="https://example.com/kyc-update",
            )
        with col_btn:
            run_url = st.button("Scan Link", type="primary", use_container_width=True)

        if run_url:
            if not url_input.strip():
                st.warning("Please enter a URL first.")
            else:
                try:
                    with st.spinner("Inspecting URL, WHOIS age, and redirect chain..."):
                        result = analyze_url(url_input)
                    _record_history(result)
                    render_result(result)
                except ValueError as exc:
                    st.error(str(exc))

    with tab_upi_qr:
        upi_col, qr_col = st.columns(2, gap="large")

        with upi_col:
            st.markdown("#### Paste UPI Payment URI")
            upi_input = st.text_input(
                "UPI URI",
                key="upi_input",
                placeholder="upi://pay?pa=name@ybl&pn=Merchant&am=500&cu=INR",
            )
            if st.button("Analyze UPI URI", type="primary", use_container_width=True):
                if not upi_input.strip():
                    st.warning("Please enter a UPI link first.")
                else:
                    try:
                        with st.spinner("Inspecting UPI parameters..."):
                            result = analyze_upi(upi_input)
                        _record_history(result)
                        st.session_state["_upi_qr_result"] = result
                    except ValueError as exc:
                        st.error(str(exc))

        with qr_col:
            st.markdown("#### Upload Payment QR Image")
            qr_file = st.file_uploader(
                "QR Image (PNG, JPG, WEBP)",
                type=["png", "jpg", "jpeg", "webp"],
            )
            if qr_file is not None:
                st.image(qr_file.getvalue(), width=180, caption="Uploaded QR preview")
                if st.button("Decode & Scan QR", type="primary", use_container_width=True):
                    try:
                        with st.spinner("Decoding QR payload..."):
                            result = analyze_qr_bytes(qr_file.getvalue())
                        _record_history(result)
                        st.session_state["_upi_qr_result"] = result
                    except ValueError as exc:
                        st.error(str(exc))

        if "_upi_qr_result" in st.session_state:
            st.divider()
            render_result(st.session_state["_upi_qr_result"])

    with tab_apk:
        st.info(
            "Safety guarantee: APKs are parsed statically with Androguard and are "
            "never executed, installed, or opened."
        )
        apk_file = st.file_uploader("Upload Android APK (max 100 MB)", type=["apk"])
        if apk_file is not None and st.button("Run Static APK Scan", type="primary"):
            apk_bytes = apk_file.getvalue()
            if len(apk_bytes) > MAX_APK_BYTES:
                st.error("APK file exceeds the 100 MB limit.")
            elif not apk_bytes:
                st.error("Uploaded APK file is empty.")
            else:
                tmp_path: Path | None = None
                try:
                    with tempfile.NamedTemporaryFile(
                        delete=False, suffix=".apk"
                    ) as tmp_file:
                        tmp_file.write(apk_bytes)
                        tmp_path = Path(tmp_file.name)
                    with st.spinner("Extracting manifest, permissions, and certificates..."):
                        result = analyze_apk(tmp_path)
                    _record_history(result)
                    render_result(result)
                except Exception as exc:
                    st.error(f"Could not analyze APK: {exc}")
                finally:
                    if tmp_path is not None and tmp_path.exists():
                        tmp_path.unlink(missing_ok=True)

    with tab_rules:
        _render_rule_matrix_tab()

    _render_capabilities_and_footer()

    # Populate Recent Scans after tab actions so it updates immediately.
    _render_history_list(history_placeholder)


if __name__ == "__main__":
    main()
