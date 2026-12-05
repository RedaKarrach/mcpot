# mcpot

MCP honeypot and MCP security auditor. Under development; the full README lands with the first release.

## Audit (available now)

```
mcpot audit server --stdio "npx -y some-server@1.2.3"   # scan what a server advertises
mcpot audit server --http https://host/mcp -H "Authorization: Bearer $TOKEN"
mcpot audit config                                     # your client configs + this folder
mcpot audit config path/to/repo -f sarif -o mcpot.sarif
mcpot lock --stdio "npx -y some-server@1.2.3"          # pin tool hashes in mcpot.lock
mcpot audit server --stdio "npx -y some-server@1.2.3" --lock mcpot.lock
mcpot audit exposure https://your-server.example/mcp   # only servers you own or may test
```

Exit codes: 0 clean, 1 findings at or above `--fail-on` (default `high`), 2 the audit could not run.
