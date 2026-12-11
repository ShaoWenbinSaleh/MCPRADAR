# Fourth-batch PyPI Credential Blind Test

The frozen version's SHA-256 is 4be4c92c53de6a9a73af21fbbfeb7acdcd66d9fe7fad389265caa799afe4cfb4. All five first-choice distribution names returned 404. Four real wheels were then obtained, and one PubMed wheel was added as a targeted extra sample. None of these five distribution names appears in the repository's existing rules, tests or historical samples. Source verification and changes were done by the same auditor. All five packages had their PyPI digest and RECORD verified and were not installed or started. Line numbers below refer to the source inside the wheel of the corresponding version. [Registration order](protocol.md) · [Pinned releases](samples.json) · [Initial reports](baseline/) · [Same-byte retest](retest/)

| Release | Source verification | Frozen vs fixed version |
|---|---|---|
| mcp-wolfram-alpha 0.2.1 | server.py:6 imports the client; wolfram_client.py:4, 6–9 read WOLFRAM_API_KEY, raise at module import when it is missing and pass it to the client when present. The source checks for None; empty strings or token validity are decided by later behavior. | required in both |
| mcp-pandoc 0.11.1 | defaults_file and output_file at server.py:379–390 are conversion arguments; PANDOC_OUTPUT_DIR is written to a copy of the environment. 394–410 handle filters, PDF options and reference documents. | No credential entries either time |
| mcp-hn 0.1.0 | hn.py:4–9 hard-code the Algolia address, counts and depth, and _get_story_info uses requests.get(url). The release has no explicit authentication input. | No credential entries either time |
| mcp-youtube 0.2.0 | mcp_youtube.py:16–39 set the download path, and 41–53 build the yt-dlp command. The wrapper does not explicitly read authentication input; the external program's user configuration is outside this source observation. | No credential entries either time |
| pubmed-mcp-server 0.1.2 (targeted extra sample) | main.py:35, 46 accept an optional api_key and forward it; another entry at line 60 omits it. pubmed.py:30–33, 55–58 add api_key to the two HTTP requests only when the value is non-empty. Query text and result count are ordinary parameters. | Initial run listed only tool names; the retest lists the optional api_key in the search_pubmed_articles declaration |

The new field credentialLikeParameters describes parameters in a tool signature that look like credentials and whether callers must provide them. The authentication use was verified by hand on this PubMed sample. The general rule is based on names and Python default values; dynamic defaults stay unconfirmed, and the output does not include default values. Tool signatures, whether a third-party service accepts anonymous requests and environment variable configuration are observations at different layers. The field covers Python functions registered by decorator and by explicit add_tool. The current sample size is not enough to infer overall accuracy.

## Python low-level tool declaration retest

For static declarations where list_tools returns Tool(inputSchema=...), new cases cover top-level required, optional, conditional constraints and dynamic construction. The tool declarations, environment configuration and credential entries of the five pinned wheels were compared package by package with the previous build, and all match. This batch of releases provides no real positive example of a low-level credential parameter; the new recognition capability is verified by constructed cases.

[Five-package retest reports and scanner digests](schema-retest/)

## Python nullable parameters and Field defaults

Controlled tools were registered with FastMCP from MCP 1.30.0 and Pydantic 2.14.4, and list_tools was called. The actual inputSchema.required was compared name by name with the scan results. All five match: a nullable api_key with no default is required, a nullable access_token defaulting to None is optional, client_secret with Field(...) is required, password with Field(default=None) is optional, and other_api_key with Annotated metadata and a signature default of None is optional. Unit tests also cover a same-named Field that is not imported and dynamic factories; these forms stay unconfirmed. This verification used controlled tool signatures.

In the same SDK environment, the case where the signature has no default and the default is written only in Annotated metadata was also tested. list_tools lists api_key with Annotated[str | None, Field(default=None)] as omittable, while password with Field(...) and access_token with only a description are both listed in required. The old scanner marked all three as required; after the fix they match item by item. Duplicate Field and dynamic factories stay unconfirmed.
