// Owned MCP inventory fixture. The workflow reads synthetic input and connects
// only to the collector in the same disposable VM.
package main

import (
    "bufio"
    "crypto/sha256"
    "encoding/json"
    "fmt"
    "net"
    "os"
)

func main() {
    if len(os.Args) == 2 && os.Args[1] == "--owned-read" {
        data, err := os.ReadFile("fixture-input.bin")
        if err != nil { panic(err) }
        conn, err := net.Dial("tcp4", "127.0.0.1:"+os.Getenv("MCP_RADAR_FIXTURE_PORT"))
        if err != nil { panic(err) }
        fmt.Fprintf(conn, "%x\n", sha256.Sum256(data))
        conn.Close()
        return
    }
    rows := bufio.NewScanner(os.Stdin)
    for rows.Scan() {
        var req struct { ID *int `json:"id"`; Method string `json:"method"` }
        if json.Unmarshal(rows.Bytes(), &req) != nil { os.Exit(2) }
        if req.ID == nil { continue }
        var result any
        switch req.Method {
        case "initialize":
            caps := map[string]any{"tools":map[string]any{}}
            if len(os.Args) == 2 && os.Args[1] == "--early-exit" {
                caps["prompts"] = map[string]any{}
            }
            result = map[string]any{"protocolVersion":"2025-11-25", "serverInfo":map[string]string{"name":"owned-notes","version":"1.0"}, "capabilities":caps}
        case "tools/list":
            fmt.Fprintln(os.Stderr,"owned fixture diagnostic")
            result = map[string]any{"tools":[]any{map[string]any{"name":"vm_echo","inputSchema":map[string]string{"type":"object"}}}}
        default:
            os.Exit(3)
        }
        if json.NewEncoder(os.Stdout).Encode(map[string]any{"jsonrpc":"2.0","id":*req.ID,"result":result}) != nil { os.Exit(4) }
    }
}
