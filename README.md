# nx200

A Go client and MCP server for the TP-Link Archer NX200 router's internal web API.

The NX200's admin UI speaks a bespoke encrypted protocol: every request and response to `/cgi_gdpr?9` is an AES-128-CBC blob accompanied by an RSA-signed anti-tamper signature, and the data model beneath it is a TR-181-style tree of `DEV2_*` objects (LTE, WAN, WiFi, DHCP, port forwards, SMS, and so on). This project reverse-engineered that protocol from the router's own JavaScript and wraps it in two things:

- a **Go library** (`internal/nx200`) you can embed in your own tools
- an **MCP server** (`cmd/nx200-mcp`) so assistants such as Claude or Lumo can query and control the router directly

The MCP layer deliberately presents **named tools per facility** (wifi, clients, SMS, firewall…) rather than exposing the raw OID machinery. The router's firmware is not gaining features, so each useful facility is pulled up into its own tool — an assistant never needs a discovery round-trip to learn what OIDs exist. Generic OID-level escape hatches remain for the rare cases the named tools don't cover.

Everything here was developed and verified live against an Archer NX200 v2.0 running firmware `1.3.0 3.0.0 v60e0.0 Build 260311`. Other TP-Link models using the same `cgi_gdpr` framework should mostly work, but field names vary per model.

---

## How the protocol works (short version)

1. `POST /cgi/getGDPRParm` returns the RSA public parameters (`nn`, `ee`) and an initial `seq` value.
2. The client generates a random 16-character AES key and IV, and logs in with a request signed as RSA(`key=...&iv=...&h=<md5(user+password)>&s=<seq+len>`) — textbook RSA, no padding, matching the router's embedded Tom Wu bignum library.
3. Session traffic after login is AES-128-CBC with that key/IV, each envelope signed as RSA(`h=...&s=<seq+len>`).
4. Two response shapes exist: **reads** return `{"error_code":0, "data":...}` while **writes** return `{"success":true, "errorcode":0}`. The login itself replies with a JS snippet (`$.ret=0;`) rather than JSON.

A notable quirk: this router has *user restriction* enabled and no username field, so the account name is the literal string `"user"`, not `"admin"`. The hash is `MD5("user" + password)`.

The router allows **one admin session at a time**. Logging in from here force-logs-out the web UI and vice versa. The clients handle this with automatic re-login (the MCP server additionally retries the login handshake once, because the router occasionally refuses a first connection).

---

## Project layout

```
nx200/
├── main.go                  # CLI: login, getlist, getobj, search, set, add, del, op
├── internal/nx200/
│   ├── client.go            # Client: login handshake, read/write operations
│   ├── crypto.go            # Textbook RSA (Tom Wu "nopadding"), AES-128-CBC/PKCS7
│   └── rand.go              # Session key generation
└── cmd/nx200-mcp/
    └── main.go              # MCP server: facility-named tools over stdio
```

---

## Environment variables

All three front ends use the same configuration:

| Variable            | Default               | Purpose                                      |
|---------------------|-----------------------|----------------------------------------------|
| `NX200_ADDR`        | `https://192.168.1.1` | Router base URL                              |
| `NX200_USER`        | `user`                | Account name (see note above)                |
| `NX200_PASS`        | *(required)*          | Admin password                               |
| `NX200_ALLOW_WRITES`| *(unset)*             | Set to `1` to enable mutating operations     |

TLS certificate verification is skipped because the router presents a self-signed certificate. This is fine on a LAN; do not point this client at an untrusted address.

---

## CLI usage

```bash
go build -o nx200 .
export NX200_PASS='your-password'

# Read operations
nx200 login                          # verify the handshake works
nx200 getlist DEV2_IP_INTF           # list a table
nx200 getobj DEV2_LTE_LINK_CFG 1,0,0,0,0,0   # get one object (stack defaults to 0,0,0,0,0,0)
nx200 search DEV2_LTE_SMS_INBOXMSGBOX pageNumber=0   # paginated search

# Write operations — only when NX200_ALLOW_WRITES=1
export NX200_ALLOW_WRITES=1
nx200 set DEV2_WIFI_AP enable=1              # set fields on an object (add "stack=..." to target a row)
nx200 add DEV2_ROUTER_V4FWD enable=1 ...     # add a table entry
nx200 del DEV2_ROUTER_V4FWD __key=3          # delete entries
nx200 op ACT_UPDATE_MAPINFO                  # trigger an ACT_* operation
```

Reads print the router's decrypted JSON. Writes print the mutation result:

```json
{
  "success": true,
  "errorcode": 0
}
```

---

## Library usage

```go
package main

import (
    "fmt"
    "log"

    "nx200/internal/nx200"
)

func main() {
    client, err := nx200.NewClient("https://192.168.1.1", "user", "your-password")
    if err != nil {
        log.Fatal(err)
    }
    if err := client.Login(); err != nil {
        log.Fatalf("login: %v", err)
    }

    // ---- Reads ----

    // Get every entry in a table.
    intf, err := client.GetList(nx200.OIDIPIntf)
    if err != nil {
        log.Fatal(err)
    }
    if rows, ok := intf.DataArray(); ok {
        for _, r := range rows {
            fmt.Println(r["name"], r["status"])
        }
    }

    // Get one object. LTE objects live under stack 1,0,0,0,0,0.
    lte, err := client.GetObject(nx200.OIDLTELinkCfg, "1,0,0,0,0,0")
    if err != nil {
        log.Fatal(err)
    }
    if m, ok := lte.DataObject(); ok {
        fmt.Println("LTE IP:", m["ipv4"], "DNS:", m["dns1v4"], "signal:", m["signalStrength"])
    }

    // Paginated search.
    sms, err := client.Search(nx200.OIDSMSInbox, map[string]interface{}{"pageNumber": "0"})

    // ---- Writes (opt-in) ----

    client.EnableWrites(true)

    res, err := client.Operate("ACT_UPDATE_MAPINFO", nil) // harmless refresh
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("success:", res.Success, "errorcode:", res.ErrorCode)

    // Generic mutations:
    // client.Set(oid, map[string]interface{}{"enable": "0", "stack": "1,0,0,0,0,0"})
    // client.Add(oid, map[string]interface{}{"enable": "1", ...})
    // client.Del(oid, map[string]interface{}{"__key": "3"})
}
```

### API reference

| Method | Description |
|--------|-------------|
| `NewClient(baseURL, user, password) (*Client, error)` | Create a client. TLS verification skipped; cookie jar managed internally. |
| `(*Client) Login() error` | Fetch RSA params + seq, generate session AES key, sign and send login, scrape the session `TokenID`. |
| `(*Client) GetList(oid string) (*ResponseEnvelope, error)` | `gl` — fetch all entries of a table OID. |
| `(*Client) GetObject(oid, stack string) (*ResponseEnvelope, error)` | `go` — fetch one object. Empty stack defaults to `0,0,0,0,0,0`. |
| `(*Client) Search(oid string, extra map[string]interface{}) (*ResponseEnvelope, error)` | `so` — paginated search with arbitrary fields. |
| `(*Client) EnableWrites(enabled bool)` / `WritesEnabled() bool` | Arm or disarm mutating calls. Writes are refused with a clear error until armed. |
| `(*Client) Set(oid string, fields map[string]interface{}) (*MutationResult, error)` | `so` — write fields to an object. Include `stack` to target one row of a table. |
| `(*Client) Add(oid string, fields map[string]interface{}) (*MutationResult, error)` | `ao` — create an entry in a table. |
| `(*Client) Del(oid string, fields map[string]interface{}) (*MutationResult, error)` | `do` — delete entries. |
| `(*Client) Operate(actOID string, fields map[string]interface{}) (*MutationResult, error)` | `op` — trigger an `ACT_*` operation (e.g. `ACT_OP_REBOOT`, `ACT_UPDATE_MAPINFO`). |

`ResponseEnvelope` offers `DataObject() (map[string]interface{}, bool)` and `DataArray() ([]map[string]interface{}, bool)` because the router returns either shape depending on the OID. `MutationResult` carries `Success`, `ErrorCode`, optional `Data`, and the raw response in `Raw`.

`Client` is safe for concurrent use: requests are serialised internally so the signed session state stays consistent.

### Known OIDs

Constants in `internal/nx200/client.go`:

| Constant | OID | Notes |
|----------|-----|-------|
| `OIDIPIntf` | `DEV2_IP_INTF` | LAN/WAN interfaces |
| `OIDLTELinkCfg` | `DEV2_LTE_LINK_CFG` | LTE session: IP, DNS, signal (stack `1,0,0,0,0,0`) |
| `OIDLTEWanCfg` | `DEV2_LTE_WAN_CFG` | LTE WAN configuration |
| `OIDRouterV4FWD` | `DEV2_ROUTER_V4FWD` | IPv4 static routes / forwarding |
| `OIDSMSInbox` | `DEV2_LTE_SMS_INBOXMSGBOX` | SMS inbox (use `Search`/`so`) |
| `OIDSMSUnread` | `DEV2_LTE_SMS_UNREADMSGBOX` | Unread SMS box (use `Search`/`so`) |
| `OIDWifiCommon` | `DEV2_ADT_WIFI_COMMON` | WiFi common settings |

Other useful OIDs (referenced by name in the MCP server): `DEV2_WIFI_SSID` and `DEV2_WIFI_AP` (per-network settings; rows carry `stack` and `X_TP_APType`), `DEV2_WIFI_RADIO`, `DEV2_WIFI_APDEV` (router self-status), `DEV2_WIFI_APDEV_ETHASSOCDEV` and `DEV2_WIFI_APDEV_ASSOCDEV` (connected clients), `DEV2_LTE_NET_STATUS`, `DEV2_FIREWALL`, `DEV2_TIME`, `DEV2_DHCPV4_SERVER`. Many more exist — the easiest way to discover them is to open the router's web UI with browser devtools and watch the `cgi_gdpr` requests.

---

## MCP server usage

Build and configure:

```bash
go build -o nx200-mcp ./cmd/nx200-mcp
```

Register it with any MCP host (Lumo, Cerys, Claude Desktop, etc.) as a **stdio** connector:

```json
{
  "command": "/path/to/nx200-mcp",
  "env": {
    "NX200_ADDR": "https://192.168.1.1",
    "NX200_PASS": "your-password",
    "NX200_ALLOW_WRITES": "1"
  }
}
```

Omit `NX200_ALLOW_WRITES` entirely for a read-only deployment — the write tools are simply not registered, so nothing on the assistant side can call them.

### Read tools (always available)

| Tool | Arguments | Description |
|------|-----------|-------------|
| `router_status` | — | At-a-glance: model, uptime, CPU, internet status, LTE WAN (IP, DNS, gateway, signal), LTE network status (registration, unread SMS count), interfaces, firewall level, time. |
| `wifi_list` | — | All WiFi networks and radios: SSID names, enabled/disabled, band, primary/guest/multi-SSID type, channel, bandwidth, standards. |
| `clients_list` | — | Connected clients: wired and wireless devices with hostnames, IPs, MACs, speeds. |
| `routes_list` | — | IPv4 static routes / forwarding table entries. |
| `firewall_get` | — | Firewall configuration: level, SPI, URL/port filtering flags. |
| `sms_list` | `box?` (`inbox`, `unread`, `outbox`, `draft`), `page?` | List SMS messages from a mailbox, paginated. |

### Write tools (only when `NX200_ALLOW_WRITES=1`)

| Tool | Arguments | Description |
|------|-----------|-------------|
| `wifi_set` | `match` (SSID name, alias or `primary`/`guest`), `fields` (e.g. `{"enable":"1"}`), optional `ssidName` | Match WiFi networks and apply settings to them; can also rename. Resolves row stacks internally. |
| `router_set` | `oid`, `fields` | Generic escape hatch: set fields on a data-model object. DANGEROUS. |
| `router_add` | `oid`, `fields` | Generic escape hatch: add a table entry. DANGEROUS. |
| `router_del` | `oid`, `fields` | Generic escape hatch: delete table entries. DANGEROUS. |
| `router_op` | `oid`, `fields?` | Generic escape hatch: trigger an `ACT_*` operation. DANGEROUS for reboot/reset variants. |
| `router_reboot` | `confirm` (must be exactly `"reboot"`) | Reboot the router. Requires explicit confirmation; drops all connections. |

The facility tools (`wifi_set`, `router_reboot`) do their own lookup work — finding matching rows, resolving stacks — so callers pass intent, not wire details. The `router_*` escape hatches remain for anything the named tools don't cover.

### Session behaviour

The server logs in lazily on the first tool call, not at startup, and retries the login once if the router refuses the handshake (which it sporadically does). If a call fails mid-session — because the web UI grabbed the single admin session, or the session expired — the client re-logs in once automatically and retries. Expect occasional login churn if the web UI is open at the same time; if you connect two MCP hosts simultaneously they will contend for the single session and trigger re-logins on each other.

---

## Security notes

- The password is held in process environment variables. Anyone who can read the connector config or the process environment can obtain it — protect the host accordingly.
- Write access is dangerous by nature: `router_set` and `router_op` can drop your internet connection, and a botched firmware or reset operation is a brick risk. Reads are safe; treat every write as one requiring deliberate intent.
- The signature scheme protects requests in transit on the wire but provides no access control beyond the password itself.
- This client implements TP-Link's encryption faithfully, including its weaknesses (512-bit textbook RSA, MD5 hashing). That is a property of the router's protocol, not a choice made here. The practical mitigation is that everything happens on your LAN over TLS.

## Testing note

Verified behaviours against the live router: login handshake (with retry), all six read tools, write-operation gating, `op ACT_UPDATE_MAPINFO` succeeding both via the CLI and via the MCP `router_op` tool, and the write-tool registration gate. Generic `set`/`add`/`del` use the router's own DM framework opcodes and response shape, but the required field set varies per OID — the first write against a new OID may need a read-modify-write: fetch the object, adjust one field, send it back whole.
