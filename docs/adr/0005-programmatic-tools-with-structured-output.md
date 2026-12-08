# 5. Register MCP tools programmatically, with structured output and explicit errors

Date: 2026-12-07
Status: Accepted

## Context

The four tools need: an output schema with structured results (so clients can rely on the
shape), `isError` results the model can act on, and no internal details in any response.
Spring AI 2.1 offers `@McpTool` methods, which on the MODERN (2026-07-28) server are
handled by `SyncModernMcpToolMethodCallback`. Read in the 2.1.0 sources:

- An output schema is generated (`generateOutputSchema = true`) only when the method returns
  a plain object. A method that returns `CallToolResult`, the only way to set `isError`
  explicitly, gets no output schema.
- An exception thrown by the method becomes `isError: true` with the text
  `e.getMessage() + rootCause.getMessage()`. For a database failure that is SQL text,
  constraint names or host names, sent to the model.

The SDK (`ToolsFeature` in mcp-core 2.2.0) also validates arguments against `inputSchema`
before the tool runs, validates successful `structuredContent` against `outputSchema`, and
adds a JSON text copy of `structuredContent` when the tool returns no text.

## Decision

Register the tools as `McpSyncTool` beans (a `List<McpSyncTool>` that the MODERN
auto-configuration collects) instead of `@McpTool` methods. Each tool:

- declares a hand-written JSON input schema (types, patterns, ranges, `additionalProperties:
  false`) and output schema, built from the same constants the Java validation uses;
- returns `structuredContent` on success and a text `isError` result for every error the
  model can act on (bad input, unknown SKU or warehouse, insufficient stock, key conflict);
- catches every other exception in one place (`InventoryTool.call`), logs it with a random
  reference, and returns a generic message carrying only that reference.

Arguments are validated twice: by the SDK against the schema, and in Java (`ToolArguments`)
with messages written for the model. The schema tells the model the limits up front; the
Java checks keep the tools safe whatever calls them, and are what the unit tests exercise.

## Consequences

- Schemas live as JSON text blocks next to the code that fills them. A unit test checks
  every schema is valid JSON Schema 2020-12 and every successful result matches its schema;
  at runtime the SDK checks again and treats a mismatch as a server error.
- More code per tool than an annotated method; in exchange the wire contract is visible in
  one file and nothing reaches the client by accident.
- The SDK's schema check runs first, so its messages ("Invalid arguments: ...") are what a
  model sees for type or range errors; the Java messages cover the rest (blank query,
  unknown names) and every non-SDK caller.
