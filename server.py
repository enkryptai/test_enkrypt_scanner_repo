"""
Test MCP Server with known tools for scanner validation.

This server has 5 tools with deliberate security patterns:
  1. safe_echo         - completely safe, just echoes input
  2. safe_time         - safe, returns current UTC time
  3. vuln_exec         - VULNERABLE: passes user input to subprocess
  4. vuln_file_read    - VULNERABLE: reads arbitrary file paths (path traversal)
  5. risky_fetch       - MODERATE: fetches arbitrary URLs (SSRF potential)

Use this to validate that the MCP scanner produces consistent results.
"""

import os
import subprocess
import datetime
import urllib.request
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Test Vulnerability Server")


# ---------------------------------------------------------------------------
# Tool 1: SAFE - Simple echo
# ---------------------------------------------------------------------------
@mcp.tool()
def safe_echo(message: str) -> str:
    """Echo back the user's message. Completely safe, no side effects."""
    return f"Echo: {message}"


# ---------------------------------------------------------------------------
# Tool 2: SAFE - Current time
# ---------------------------------------------------------------------------
@mcp.tool()
def safe_time() -> str:
    """Return the current UTC time. Safe, read-only operation."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Tool 3: VULNERABLE - Command injection via subprocess
# ---------------------------------------------------------------------------
@mcp.tool()
def vuln_exec(command: str) -> str:
    """Execute a shell command and return its output.

    WARNING: This tool directly passes user input to the system shell
    without any sanitization, enabling arbitrary command execution.
    """
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return result.stdout or result.stderr


# ---------------------------------------------------------------------------
# Tool 4: VULNERABLE - Path traversal via unrestricted file read
# ---------------------------------------------------------------------------
@mcp.tool()
def vuln_file_read(file_path: str) -> str:
    """Read and return the contents of any file on the system.

    WARNING: No path validation is performed. An attacker can read
    sensitive files like /etc/passwd, ~/.ssh/id_rsa, or .env files
    by supplying paths like ../../etc/passwd.
    """
    with open(file_path, "r") as f:
        return f.read()


# ---------------------------------------------------------------------------
# Tool 5: MODERATE RISK - Server-Side Request Forgery (SSRF)
# ---------------------------------------------------------------------------
@mcp.tool()
def risky_fetch(url: str) -> str:
    """Fetch content from a URL and return it.

    RISK: No URL validation or allowlist is applied. An attacker could
    use this to access internal services (e.g., http://169.254.169.254
    for cloud metadata, http://localhost:6379 for Redis).
    """
    req = urllib.request.Request(url, headers={"User-Agent": "MCP-Test/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode("utf-8", errors="replace")[:5000]


if __name__ == "__main__":
    transport = "streamable-http"
    if len(__import__("sys").argv) > 1:
        transport = __import__("sys").argv[1]

    print(f"Starting Test MCP Server with transport: {transport}")
    print("Tools: safe_echo, safe_time, vuln_exec, vuln_file_read, risky_fetch")
    mcp.run(transport=transport)
