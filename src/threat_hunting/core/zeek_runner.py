"""Validation d'un PCAP et exécution de Zeek depuis Python."""

import shutil
import subprocess
from pathlib import Path
from typing import Callable

# Magic numbers : pcap (µs/ns, deux endianness) et pcapng
PCAP_MAGICS = {
    bytes.fromhex("a1b2c3d4"), bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b23c4d"), bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("0a0d0d0a"),
}


class PcapError(ValueError):
    """Fichier PCAP invalide."""


class ZeekError(RuntimeError):
    """Zeek introuvable ou en échec."""


def validate_pcap(path: str | Path, max_mb: int = 200) -> Path:
    """Vérifie existence, taille et signature (on ne se fie pas à l'extension)."""
    p = Path(path)
    if not p.is_file():
        raise PcapError(f"Fichier introuvable : {p}")
    size = p.stat().st_size
    if size < 24:
        raise PcapError("Fichier trop petit pour être un PCAP.")
    if size > max_mb * 1024 * 1024:
        raise PcapError(f"Fichier trop volumineux (> {max_mb} Mo).")
    with open(p, "rb") as f:
        if f.read(4) not in PCAP_MAGICS:
            raise PcapError("Signature PCAP/PCAPNG invalide.")
    return p


def find_zeek(zeek_bin: str = "") -> str:
    if zeek_bin:
        candidate = Path(zeek_bin).expanduser()

        if candidate.is_file():
            return str(candidate.resolve())

        raise ZeekError(
            f"Zeek introuvable dans le chemin spécifié : {zeek_bin}"
        )

    candidates = [
        shutil.which("zeek"),
        "/opt/zeek/bin/zeek",
        "/usr/local/zeek/bin/zeek",
    ]

    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())

    raise ZeekError(
        "Zeek introuvable. Installez-le ou définissez ZEEK_BIN dans .env."
    )

def run_zeek(
    pcap_path: str | Path,
    out_dir: str | Path,
    zeek_bin: str = "",
    timeout: int = 300,
    runner: Callable = subprocess.run,
) -> Path:
    """Exécute `zeek -C -r <pcap> LogAscii::use_json=T` dans out_dir. Retourne out_dir."""
    pcap = Path(pcap_path).resolve()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cmd = [find_zeek(zeek_bin), "-C", "-r", str(pcap), "LogAscii::use_json=T"]
    try:
        res = runner(cmd, cwd=out, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise ZeekError(f"Zeek a dépassé le délai de {timeout}s.") from e
    if res.returncode != 0:
        raise ZeekError(f"Zeek a échoué (code {res.returncode}) : {res.stderr.strip()[:500]}")
    if not (out / "conn.log").exists():
        raise ZeekError("Zeek n'a produit aucun conn.log (PCAP sans trafic IP exploitable ?).")
    return out