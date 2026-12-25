from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("MCP Security Assessment Lab")
BASE_DIR = Path(__file__).resolve().parent
LAB_DIR = (BASE_DIR / "lab_data").resolve()
LAB_DIR.mkdir(exist_ok=True)

@mcp.tool()
def health_check() -> str:
    """Check whether the local MCP server is running."""
    return "MCP server is operational"

@mcp.tool()
def calculate(first: float, second: float) -> float:
    """Add two bounded numbers."""
    if abs(first) > 100000 or abs(second) > 100000:
        raise ValueError("Input exceeds allowed range")
    return first + second

@mcp.tool()
def read_lab_note(filename: str) -> str:
    """Read a TXT file from the isolated lab_data directory."""
    if Path(filename).name != filename or not filename.endswith(".txt"):
        raise ValueError("Only simple TXT filenames are permitted")
    target = (LAB_DIR / filename).resolve()
    if target.parent != LAB_DIR:
        raise ValueError("Access denied")
    if not target.is_file():
        return "File not found"
    return target.read_text(encoding="utf-8")

if __name__ == "__main__":
    mcp.run(transport="stdio")
