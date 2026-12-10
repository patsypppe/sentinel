# Benchmark: published MCP servers, linted

30 servers attempted, **29 started and listed tools** (1 did not start, or listed no tools, within the timeout on this machine).
Across those 29 servers: **363 tools, 1357 parameters**.

| Finding | Servers affected | Detail |
|---|---|---|
| Parameters documented nowhere (not in the schema, not in the description text) | **6 of 29** | 159 of 1357 parameters (11%) |
| Parameters documented only in the description text, not the schema | 3 of 29 | 62 of 1357 parameters |
| Self-explanatory parameters (`path`, enums, `limit`, ...) | | 109 of 1357 |
| Parameters documented in the schema | | 1027 of 1357 parameters |
| Stub or missing tool description | **0 of 29** | 0 tools have no description at all |
| Tool list not in a stable order | 0 of 29 | |
| Illegal characters in a tool name | 0 of 29 | |
| Hidden characters or instruction-override text in a description | 0 of 29 | |
| Description mentions a credential path (`.env`, `.aws`) | 2 of 29 | usually benign, e.g. a warning |

## Per server

| Server | Tools | In schema / text only / self-evident / nowhere | Rules failed |
|---|---|---|---|
| server-memory | 9 | 8 / 0 / 0 / 0 | tools-sorted-by-name |
| server-filesystem | 14 | 8 / 0 / 12 / 5 | parameters-are-described, tools-sorted-by-name |
| server-everything | 13 | 15 / 0 / 1 / 0 | tools-sorted-by-name |
| server-sequential-thinking | 1 | 9 / 0 / 0 / 0 | none |
| server-puppeteer | 7 | 15 / 0 / 0 / 0 | tools-sorted-by-name |
| server-github | 26 | 79 / 0 / 20 / 31 | parameters-are-described, tools-sorted-by-name |
| server-brave-search | 2 | 5 / 0 / 0 / 0 | tools-sorted-by-name |
| server-slack | 8 | 17 / 0 / 0 / 0 | tools-sorted-by-name |
| server-google-maps | 7 | 14 / 0 / 0 / 0 | tools-sorted-by-name |
| playwright-mcp | 25 | 70 / 0 / 0 / 0 | tools-sorted-by-name |
| context7 | 2 | 5 / 0 / 0 / 0 | tools-sorted-by-name |
| notion | 24 | 40 / 0 / 4 / 27 | parameters-are-described, tools-sorted-by-name |
| firecrawl | 28 | 55 / 24 / 44 / 71 | parameters-are-described, tools-sorted-by-name |
| chrome-devtools | 32 | 121 / 0 / 0 / 0 | none |
| desktop-commander | 25 | 0 / 29 / 23 / 20 | parameters-are-described, tool-description-injection, tools-sorted-by-name |
| tavily | 5 | 42 / 0 / 0 / 0 | tools-sorted-by-name |
| exa | 2 | 4 / 0 / 0 / 0 | tools-sorted-by-name |
| figma-developer | 2 | 7 / 0 / 0 / 0 | tools-sorted-by-name |
| mcp-server-kubernetes | 23 | 146 / 0 / 1 / 5 | parameters-are-described, tools-sorted-by-name |
| browser-tools | 16 | 37 / 0 / 0 / 0 | tools-sorted-by-name |
| playwright-executeautomation | 33 | 82 / 0 / 0 / 0 | tools-sorted-by-name |
| mcp-server-fetch | 1 | 4 / 0 / 0 / 0 | none |
| mcp-server-git | - | - | no tools listed (did not start, or listed none) |
| mcp-server-time | 2 | 4 / 0 / 0 / 0 | tools-sorted-by-name |
| markitdown | 1 | 0 / 0 / 1 / 0 | none |
| duckduckgo | 3 | 0 / 9 / 0 / 0 | tools-sorted-by-name |
| arxiv | 19 | 55 / 0 / 0 / 0 | tools-sorted-by-name |
| basic-memory | 27 | 162 / 0 / 3 / 0 | tools-sorted-by-name |
| aws-documentation | 5 | 15 / 0 / 0 / 0 | tool-description-injection, tools-sorted-by-name |
| mcp-pandoc | 1 | 8 / 0 / 0 / 0 | none |
