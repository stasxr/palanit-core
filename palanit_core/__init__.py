"""PALANIT Core — a watchtower for AI agents.

Open-source scanner for MCP servers and AI-agent tool manifests.
"""
from .models import Severity, Finding, ScanResult
from .engine import scan_files, scan_data

__version__ = "0.2.0"
__all__ = ["Severity", "Finding", "ScanResult", "scan_files", "scan_data", "__version__"]
