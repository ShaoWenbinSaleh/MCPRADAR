#!/usr/bin/env node
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

const tools = new Map();
const server = {
  registerTool(name, declaration, handler) {
    tools.set(name, { name, ...declaration });
  },
};
server.registerTool("vm_echo", { inputSchema: { type: "object" } }, async () => ({}));

export function dispatch(request) {
  if (!Object.hasOwn(request, "id")) return null;
  let result;
  if (request.method === "initialize") {
    result = {protocolVersion: "2025-11-25", serverInfo: {name: "owned-notes", version: "1.0"}, capabilities: {tools: {}}};
  } else if (request.method === "tools/list") {
    result = {tools: [...tools.values()]};
  } else {
    return {jsonrpc: "2.0", id: request.id, error: {code: -32601, message: "Unknown owned fixture method"}};
  }
  return {jsonrpc: "2.0", id: request.id, result};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for await (const line of createInterface({ input: process.stdin })) {
    const reply = dispatch(JSON.parse(line));
    if (reply) console.log(JSON.stringify(reply));
  }
}
