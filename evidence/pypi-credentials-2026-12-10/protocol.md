# Pre-registration of the PyPI Credential Classification Blind Test

On 2026-12-10, this round's samples were fixed before looking at release source or scan output. Searching the repository's existing rules, tests and historical evidence found no Tavily, Perplexity or Qdrant. Two search services and one vector database service were chosen to cover different ways of using credentials.

1. `mcp-server-tavily`
2. `mcp-server-perplexity`
3. `mcp-server-qdrant`

Using the workspace's frozen wheel as of the start of this round, fetch the then-current release of each name from PyPI, keeping the file name, version and official SHA-256. Pinned releases are inspected read-only; the code under test is not installed, imported or started. Collection failures or insufficient coverage still count among the three pre-registered samples.

Only after all initial runs finish, read the entry points, configuration and credential use sites of the same releases. For each item record the variable, the actual path when missing, substitutable inputs, line numbers and the original judgment. Distinguish required at startup, required on an operation path, optional, not provable from the release, and ordinary configuration. Variables read implicitly by dependency libraries are noted separately. A variable name alone does not prove permissions or necessity.

Fixes use general rules with positive and negative examples, and retests use the same release bytes. Retests are counted separately and do not count as new independent blind tests. "Independent" in this round means the samples did not take part in developing existing rules; source verification was done by the same auditor.

Note added during collection: PyPI returned HTTP 404 for the pre-registered `mcp-server-tavily`. That entry is kept, and `mcp-server-sqlite` was registered as an additional local-database control before reading any wheel source or producing initial reports. Four sampling attempts in total.

Additional batch: after reading the first batch's source and before any analyzer change, `mcp-obsidian` was registered separately. Existing rules, tests and evidence have no record of this package. This targeted extra sample checks the startup path of authenticated applications; it is listed apart from the first batch and uses the same frozen scanner.
