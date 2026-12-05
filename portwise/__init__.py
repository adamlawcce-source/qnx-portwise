"""qnx-portwise: report what breaks when porting Linux C/C++ to QNX SDP 8.0."""

from .scanner import Finding, ScanResult, scan
from .version import __version__

__all__ = ["Finding", "ScanResult", "scan", "__version__"]
