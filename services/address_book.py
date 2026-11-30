"""Names and trusted marks for addresses, kept on this PC (release 0.8, spec 2026-11-30 5.2).

Private addresses only mean something on their own network (two homes can both have a
192.168.1.1), so the book belongs to this installation and lives in its state folder, which
``cloud_outbox.restrict_owner`` already limits to the PC's owner. A trusted mark only adds context:
it never hides an alert.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from services.network_side import parse

NAME_LENGTH = 40
MAX_ENTRIES = 1000


def _clean_name(name) -> str:
    text = " ".join(str(name or "").split())
    if len(text) > NAME_LENGTH:
        raise ValueError(f"A name can be at most {NAME_LENGTH} characters.")
    if not text.isprintable() or any(character != " " and character.isspace()
                                     for character in str(name or "").strip()):
        raise ValueError("A name can only use letters, digits, spaces and punctuation.")
    return text


def _canonical(address) -> str:
    parsed = parse(address)
    if parsed is None:
        raise ValueError(f"{address or 'That'} is not an IP address.")
    return str(parsed)


class AddressBook:
    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._entries: dict[str, dict] | None = None

    def _load(self) -> dict[str, dict]:
        if self._entries is not None:
            return self._entries
        entries: dict[str, dict] = {}
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            text = None
        if text is not None:
            try:
                data = json.loads(text)
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                # Kept for a person to look at; the book starts again empty.
                os.replace(self.path, self.path.with_name(self.path.name + ".bad"))
                data = {}
            for address, entry in data.items():
                parsed = parse(address)
                if (parsed is None or not isinstance(entry, dict)
                        or not isinstance(entry.get("name"), str)
                        or not isinstance(entry.get("trusted"), bool)):
                    continue
                try:
                    entries[str(parsed)] = {"name": _clean_name(entry["name"]),
                                            "trusted": entry["trusted"]}
                except ValueError:
                    continue
        self._entries = entries
        return entries

    def _save(self, entries):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(json.dumps(entries, indent=1, sort_keys=True), encoding="utf-8")
        os.replace(temporary, self.path)

    def all(self) -> dict[str, dict]:
        with self._lock:
            return {address: dict(entry) for address, entry in self._load().items()}

    def get(self, address) -> dict | None:
        parsed = parse(address)
        if parsed is None:
            return None
        with self._lock:
            entry = self._load().get(str(parsed))
            return dict(entry) if entry else None

    def set(self, address, name, trusted) -> dict | None:
        """Save a name and trusted mark; an empty name without trust forgets the address."""
        key = _canonical(address)
        text = _clean_name(name)
        trusted = bool(trusted)
        with self._lock:
            entries = dict(self._load())
            if not text and not trusted:
                entries.pop(key, None)
                entry = None
            else:
                if key not in entries and len(entries) >= MAX_ENTRIES:
                    raise ValueError(f"The address book is full ({MAX_ENTRIES:,} addresses). "
                                     "Remove a name first.")
                entry = {"name": text, "trusted": trusted}
                entries[key] = entry
            self._save(entries)
            self._entries = entries
            return dict(entry) if entry else None

    def forget(self, address):
        parsed = parse(address)
        if parsed is None:
            return
        with self._lock:
            entries = dict(self._load())
            if entries.pop(str(parsed), None) is not None:
                self._save(entries)
            self._entries = entries
