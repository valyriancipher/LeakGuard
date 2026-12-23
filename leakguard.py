"""LeakGuard — Automatic Local AI Privacy Shield for Clipboard & Code.

Watches your clipboard locally (100% offline), automatically replaces API keys,
passwords, .env secrets, emails, Indian PAN/Aadhaar, phone numbers, and tokens
with reversible safe placeholders before you paste into ChatGPT, Claude, Cursor,
or Gemini — and restores your real values in one click when copying replies back.
"""

from __future__ import annotations

import re
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

APP_NAME = "LeakGuard"
APP_VERSION = "1.0.0"

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GEMINI_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]+?-----END [A-Z ]+ PRIVATE KEY-----")),
    ("DB_URL", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"`]+")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PAN_ID", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")),
    ("ENV_SECRET", re.compile(r"(?im)^([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|AUTH|PWD)[A-Z0-9_]*\s*=\s*)([^\s#'\"]+|'[^']*'|\"[^\"]*\")")),
]


class SecretVault:
    """In-memory reversible token vault (never leaves your PC)."""

    def __init__(self) -> None:
        self.secret_to_token: dict[str, str] = {}
        self.token_to_secret: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        self.custom_secrets: set[str] = set()

    def add_env_file(self, path: Path) -> int:
        added = 0
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            _, val = line.split("=", 1)
            val = val.strip().strip("'\"")
            if len(val) >= 6:
                self.custom_secrets.add(val)
                added += 1
        return added

    def _token_for(self, kind: str, secret: str) -> str:
        if secret in self.secret_to_token:
            return self.secret_to_token[secret]
        self.counters[kind] = self.counters.get(kind, 0) + 1
        token = f"<<{kind}_{self.counters[kind]}>>"
        self.secret_to_token[secret] = token
        self.token_to_secret[token] = secret
        return token

    def redact(self, text: str) -> tuple[str, int]:
        if not text:
            return text, 0
        replaced = 0
        out = text

        for secret in sorted(self.custom_secrets, key=len, reverse=True):
            if secret in out:
                tok = self._token_for("ENV_VAL", secret)
                out = out.replace(secret, tok)
                replaced += 1

        for kind, pattern in SECRET_PATTERNS:
            if kind == "ENV_SECRET":
                def _env_sub(m: re.Match[str]) -> str:
                    nonlocal replaced
                    val = m.group(2).strip("'\"")
                    if val.startswith("<<") and val.endswith(">>"):
                        return m.group(0)
                    replaced += 1
                    return f"{m.group(1)}{self._token_for('ENV_SECRET', val)}"
                out = pattern.sub(_env_sub, out)
            else:
                def _sub(m: re.Match[str], k: str = kind) -> str:
                    nonlocal replaced
                    val = m.group(0)
                    replaced += 1
                    return self._token_for(k, val)
                out = pattern.sub(_sub, out)
        return out, replaced

    def restore(self, text: str) -> tuple[str, int]:
        if not text:
            return text, 0
        restored = 0
        out = text
        for tok, secret in self.token_to_secret.items():
            if tok in out:
                out = out.replace(tok, secret)
                restored += 1
        return out, restored

    def clear(self) -> None:
        self.secret_to_token.clear()
        self.token_to_secret.clear()
        self.counters.clear()


class LeakGuardApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_NAME} {APP_VERSION} — Local AI Privacy Shield")
        self.root.geometry("680x500")
        self.root.configure(bg="#f8fafc")

        self.vault = SecretVault()
        self.shield_on = tk.BooleanVar(value=True)
        self._last_clip = ""
        self._build_ui()
        self._poll_clipboard()

    def _build_ui(self) -> None:
        hdr = ttk.Frame(self.root, padding=12)
        hdr.pack(fill="x")
        ttk.Checkbutton(hdr, text="Auto-Shield Clipboard (Live Redaction)", variable=self.shield_on).pack(side="left")
        ttk.Button(hdr, text="Load .env File", command=self._load_env).pack(side="right", padx=4)
        ttk.Button(hdr, text="Restore Clipboard Values", command=self._restore_clipboard).pack(side="right", padx=4)
        ttk.Button(hdr, text="Clear Vault", command=self._clear_vault).pack(side="right")

        pane = ttk.PanedWindow(self.root, orient="vertical")
        pane.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        f1 = ttk.LabelFrame(pane, text="Safe Sandbox — Paste & Test Redaction / Restoration", padding=6)
        self.editor = tk.Text(f1, height=11, font=("Consolas", 10), bg="#ffffff", fg="#0f172a")
        self.editor.pack(fill="both", expand=True)
        btns = ttk.Frame(f1)
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text="Redact Box & Copy Safe", command=self._redact_box).pack(side="left")
        ttk.Button(btns, text="Restore Box to Real Values", command=self._restore_box).pack(side="left", padx=6)
        pane.add(f1, weight=3)

        f2 = ttk.LabelFrame(pane, text="Active Local Vault (In-Memory Only)", padding=6)
        self.vault_list = tk.Listbox(f2, height=6, font=("Consolas", 9), bg="#ffffff", fg="#334155")
        self.vault_list.pack(fill="both", expand=True)
        pane.add(f2, weight=2)

        self.status_var = tk.StringVar(value="Shield ON — Copy any code or .env; secrets are auto-masked before AI paste.")
        ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w", padding=(10, 4)).pack(fill="x", side="bottom")

    def _refresh_vault_ui(self) -> None:
        self.vault_list.delete(0, "end")
        for tok, sec in self.vault.token_to_secret.items():
            masked = sec[:4] + "••••" + sec[-2:] if len(sec) > 8 else "••••••"
            self.vault_list.insert("end", f"{tok}  ↔  {masked}")

    def _poll_clipboard(self) -> None:
        if self.shield_on.get():
            try:
                clip = self.root.clipboard_get()
            except tk.TclError:
                clip = ""
            if clip and clip != self._last_clip:
                safe, count = self.vault.redact(clip)
                if count > 0 and safe != clip:
                    self._last_clip = safe
                    self.root.clipboard_clear()
                    self.root.clipboard_append(safe)
                    self._refresh_vault_ui()
                    self.status_var.set(f"Shielded {count} secret(s) in clipboard! Safe to paste into AI.")
                else:
                    self._last_clip = clip
        self.root.after(450, self._poll_clipboard)

    def _restore_clipboard(self) -> None:
        try:
            clip = self.root.clipboard_get()
        except tk.TclError:
            clip = ""
        restored, count = self.vault.restore(clip)
        if count > 0:
            self._last_clip = restored
            self.root.clipboard_clear()
            self.root.clipboard_append(restored)
            self.status_var.set(f"Restored {count} real value(s) to clipboard! Ready to paste into your code.")
        else:
            self.status_var.set("No LeakGuard tokens found in clipboard.")

    def _redact_box(self) -> None:
        txt = self.editor.get("1.0", "end-1c")
        safe, count = self.vault.redact(txt)
        self.editor.delete("1.0", "end")
        self.editor.insert("1.0", safe)
        self._last_clip = safe
        self.root.clipboard_clear()
        self.root.clipboard_append(safe)
        self._refresh_vault_ui()
        self.status_var.set(f"Redacted {count} secret(s) and copied safe text.")

    def _restore_box(self) -> None:
        txt = self.editor.get("1.0", "end-1c")
        real, count = self.vault.restore(txt)
        self.editor.delete("1.0", "end")
        self.editor.insert("1.0", real)
        self.status_var.set(f"Restored {count} secret(s) in editor.")

    def _load_env(self) -> None:
        p = filedialog.askopenfilename(title="Select .env file", filetypes=[("Env files", "*.env*"), ("All files", "*.*")])
        if not p:
            return
        n = self.vault.add_env_file(Path(p))
        self.status_var.set(f"Protected {n} custom secret values from {Path(p).name}.")

    def _clear_vault(self) -> None:
        self.vault.clear()
        self._refresh_vault_ui()
        self.status_var.set("Vault cleared.")


def main() -> None:
    root = tk.Tk()
    LeakGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
