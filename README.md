# MCP Server Exploitation & Security Assessment Lab

A small, local, defensive starter project for learning MCP server security. It includes a sample MCP server, basic source-pattern checks, synthetic prompt-injection string tests, and JSON reporting.

> Scope and safety: run only against this local lab or systems you own or are explicitly authorized to assess. This starter is not a full MCP penetration-testing framework. Its string checks are demonstrations, not reliable prompt-injection protection.

## Requirements

- Python 3.10+
- `pip`
- Optional: Node.js/npm for MCP Inspector

## Kali Linux setup

```bash
sudo apt update
sudo apt install -y python3 python3-venv
cd mcp-security-lab
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run the assessment

```bash
python run_assessment.py
```

A JSON report is written to `reports/`.

## Run the MCP server

```bash
python server.py
```

The server uses MCP stdio transport. It is intended to be launched by an MCP client; it does not expose a browser website. Stop it with `Ctrl+C` when running interactively.

## Optional: MCP Inspector

In a separate terminal, from the project directory with the virtual environment activated:

```bash
npx -y @modelcontextprotocol/inspector python server.py
```

If your Inspector version expects a different launch flow, consult its current documentation. Keep the server local and do not expose it to an untrusted network.

## Included files

- `server.py` — local MCP server with health, arithmetic, and constrained lab-file tools.
- `security_checks.py` — basic static pattern checks and synthetic string tests.
- `run_assessment.py` — runs checks and writes a JSON report.
- `lab_data/example.txt` — harmless sample file for the file-reading tool.

## Limitations / next steps

The scanner currently inspects only `server.py` and checks a few source patterns. It does not establish exploitability, enumerate all MCP protocol risks, test real authentication, or detect sophisticated indirect prompt injection. Extend it with protocol-aware tests, tool permission reviews, authentication/authorization checks, audit logging, and human-reviewed findings.
