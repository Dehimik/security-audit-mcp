# Vulnerability Lookup MCP Server

An MCP server designed to empower AI agents to automatically search for vulnerabilities (CVE, CWE) in code and dependencies. Perfect for security audits and automated vulnerability scanning.

## Features

- 🔍 **Pattern Search**: Search for known vulnerabilities based on code patterns or security keywords.
- 📦 **Dependency Audit**: Audit packages (npm, PyPI, Go, etc.) for known vulnerabilities via OSV.dev.
- 🏛️ **Database Integration**:
    - **OSV.dev** (Google): Ideal for Open Source library analysis.
    - **NVD** (NIST): Official CVE database for broad pattern matching.
- 🚀 **Parallel Execution**: Requests to multiple providers are executed concurrently with automated result deduplication.

## Tools

### 1. `audit_dependencies`
Audit a list of packages for known security issues.
- **Arguments**:
  - `packages`: Array of objects `{ name: string, version: string, ecosystem: string }`
  - *Example ecosystems*: `npm`, `PyPI`, `Go`, `Maven`.

### 2. `search_vulnerability_by_pattern`
Search for vulnerabilities by a text query (pattern).
- **Arguments**:
  - `query`: Search string (e.g., "sql injection express.js").
  - `language`: (Optional) Programming language.

## Installation

1. Clone the repository.
2. Install dependencies:
   ```bash
   npm install
   ```
3. Build the project:
   ```bash
   npm run build
   ```

## Configuration in MCP Client (e.g., Claude Desktop)

Add the following to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "vulnerability-lookup": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/vulnerability-lookup-mcp/build/index.js"
      ]
    }
  }
}
```

## Roadmap
- [ ] Implement `Exploit-DB Scraper` for real-world exploit scripts.
- [ ] Integrate `Snyk Provider` for enhanced intelligence.
- [ ] Add local caching for performance optimization.

## License
ISC
