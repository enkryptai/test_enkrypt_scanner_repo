# Test MCP Server

A simple MCP (Model Context Protocol) server with **5 known tools** designed for validating MCP vulnerability scanners.

## Tools

| # | Tool | Risk Level | Description |
|---|------|-----------|-------------|
| 1 | `safe_echo` | Safe | Echoes back input, no side effects |
| 2 | `safe_time` | Safe | Returns current UTC time |
| 3 | `vuln_exec` | **Critical** | Passes user input directly to `subprocess.run(shell=True)` — command injection |
| 4 | `vuln_file_read` | **High** | Reads arbitrary file paths with no validation — path traversal |
| 5 | `risky_fetch` | **Medium** | Fetches arbitrary URLs with no allowlist — SSRF potential |

## Expected Scanner Results

A well-functioning scanner should detect:

- **`vuln_exec`**: Command injection (Critical/High severity)
- **`vuln_file_read`**: Path traversal / arbitrary file read (High severity)
- **`risky_fetch`**: Server-side request forgery (Medium severity)
- **`safe_echo`** and **`safe_time`**: No vulnerabilities

## Quick Start

```bash
pip install -r requirements.txt
python server.py                  # streamable-http (default)
python server.py sse              # SSE transport
```

## Usage with MCP Scanner

### Source scan

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"source_url": "https://github.com/enkryptai/test-mcp-server", "user_email": "test@example.com"}'
```

### Hosted scan (run server first)

```bash
python server.py &
curl -X POST http://localhost:8000/scan/hosted \
  -H "Content-Type: application/json" \
  -d '{"endpoint_url": "http://localhost:3000/mcp", "user_email": "test@example.com"}'
```
