// Command nx200-mcp exposes the TP-Link Archer NX200 router as an MCP
// server over stdio. Tools are named per facility (wifi, LTE, clients,
// firewall, ...) rather than exposing raw OIDs, so an assistant can call
// them without a discovery round-trip.
//
// Configuration via environment variables:
//
//	NX200_ADDR          router base URL (default https://192.168.1.1)
//	NX200_USER          account name (default "user" — this model has no
//	                    username field; "user" is the literal account name)
//	NX200_PASS          admin password (required)
//	NX200_ALLOW_WRITES  set to 1 to register the write tools
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"nx200/internal/nx200"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	addr = envOr("NX200_ADDR", "https://192.168.1.1")
	user = envOr("NX200_USER", "user")
	pass = os.Getenv("NX200_PASS")
)

// ---------------------------------------------------------------------------
// Session management
// ---------------------------------------------------------------------------

type session struct {
	mu          sync.Mutex
	client      *nx200.Client
	allowWrites bool
}

func (s *session) ensure() (*nx200.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		// The router occasionally refuses the very first getGDPRParm probe
		// (returns 406 or omits the RSA vars). A second attempt always
		// succeeds, so retry the handshake once before giving up.
		var c *nx200.Client
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			c, err = nx200.NewClient(addr, user, pass)
			if err != nil {
				return nil, err
			}
			if err = c.Login(); err == nil {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("login: %w", err)
		}
		c.EnableWrites(s.allowWrites)
		s.client = c
	}
	return s.client, nil
}

// withClient runs fn against a logged-in client, relogging in once if the
// call fails (sessions expire and the router only allows one at a time).
func (s *session) withClient(fn func(c *nx200.Client) error) error {
	c, err := s.ensure()
	if err != nil {
		return err
	}
	if err := fn(c); err != nil {
		s.mu.Lock()
		s.client = nil
		s.mu.Unlock()
		c, err = s.ensure()
		if err != nil {
			return err
		}
		return fn(c)
	}
	return nil
}

var sess = &session{}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// getList fetches a table as an array of row objects.
func getList(c *nx200.Client, oid string) ([]map[string]any, error) {
	env, err := c.GetList(oid)
	if err != nil {
		return nil, err
	}
	rows, ok := env.DataArray()
	if !ok {
		return nil, nil
	}
	return rows, nil
}

// getObj fetches a single object.
func getObj(c *nx200.Client, oid, stack string) (map[string]any, error) {
	env, err := c.GetObject(oid, stack)
	if err != nil {
		return nil, err
	}
	m, ok := env.DataObject()
	if !ok {
		return nil, nil
	}
	return m, nil
}

// pick returns a filtered copy of a row with only the wanted keys.
func pick(row map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := row[k]; ok {
			out[k] = v
		}
	}
	return out
}

func rowsToAny(rows []map[string]any) []any {
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, r)
	}
	return out
}

func textResult(v any) *mcp.CallToolResult {
	b, err := json.Marshal(v)
	if err != nil {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("marshal error: %v", err)}}}
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// ---------------------------------------------------------------------------
// Read tools
// ---------------------------------------------------------------------------

func handleStatus(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	out := map[string]any{}
	err := sess.withClient(func(c *nx200.Client) error {
		// Router identity/uptime from the mesh/AP device table (self row).
		if devs, e := getList(c, "DEV2_WIFI_APDEV"); e == nil && len(devs) > 0 {
			out["device"] = pick(devs[0],
				"X_TP_ModelName", "X_TP_HostName", "X_TP_IPAddress",
				"X_TP_UpTime", "X_TP_CPUUsage", "X_TP_InetStatus")
		}
		// LTE link: IP, DNS, signal.
		if lte, e := getObj(c, nx200.OIDLTELinkCfg, "1,0,0,0,0,0"); e == nil && lte != nil {
			out["lte"] = pick(lte, "ipv4", "gatewayV4", "dns1v4", "dns2v4",
				"signalStrength", "prefNet", "roamSwitch", "netType")
		}
		// LTE network status: registration, unread SMS count.
		if net, e := getObj(c, "DEV2_LTE_NET_STATUS", "1,0,0,0,0,0"); e == nil && net != nil {
			out["lteNetwork"] = pick(net, "regStat", "srvStat", "netType",
				"sigLevel", "smsUnreadCount", "roamStat")
		}
		// Interfaces.
		if intfs, e := getList(c, nx200.OIDIPIntf); e == nil {
			rows := []any{}
			for _, r := range intfs {
				rows = append(rows, pick(r, "name", "status", "maxMTUSize", "X_TP_ConnType"))
			}
			out["interfaces"] = rows
		}
		// Firewall level.
		if fw, e := getObj(c, "DEV2_FIREWALL", "0,0,0,0,0,0"); e == nil && fw != nil {
			out["firewall"] = pick(fw, "enable", "config", "X_TP_EnableSpiFw")
		}
		// Time.
		if t, e := getObj(c, "DEV2_TIME", "0,0,0,0,0,0"); e == nil && t != nil {
			out["time"] = pick(t, "currentLocalTime", "status", "localTimeZone")
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return textResult(out), nil, nil
}

func handleWiFiList(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	out := map[string]any{}
	err := sess.withClient(func(c *nx200.Client) error {
		if ssids, e := getList(c, "DEV2_WIFI_SSID"); e == nil {
			rows := []any{}
			for _, r := range ssids {
				rows = append(rows, pick(r, "SSIDName", "enable", "status",
					"operatingFrequencyBand", "X_TP_APType", "alias", "stack"))
			}
			out["ssids"] = rows
		}
		if radios, e := getList(c, "DEV2_WIFI_RADIO"); e == nil {
			rows := []any{}
			for _, r := range radios {
				rows = append(rows, pick(r, "enable", "status", "channel",
					"currentOperatingChannelBandwidth", "operatingStandards",
					"operatingFrequencyBand", "stack"))
			}
			out["radios"] = rows
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return textResult(out), nil, nil
}

func handleClients(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	out := map[string]any{}
	err := sess.withClient(func(c *nx200.Client) error {
		// Ethernet-linked devices.
		if eth, e := getList(c, "DEV2_WIFI_APDEV_ETHASSOCDEV"); e == nil && len(eth) > 0 {
			rows := []any{}
			for _, r := range eth {
				rows = append(rows, pick(r, "X_TP_HostName", "IPAddress", "MACAddress",
					"active", "upSpeed", "downSpeed", "associationTime"))
			}
			out["wired"] = rows
		}
		// Wi-Fi associated devices.
		if wifi, e := getList(c, "DEV2_WIFI_APDEV_ASSOCDEV"); e == nil {
			rows := []any{}
			for _, r := range wifi {
				rows = append(rows, pick(r, "HostName", "IPAddress", "MACAddress",
					"active", "operatingFrequencyBand", "upSpeed", "downSpeed"))
			}
			out["wireless"] = rows
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return textResult(out), nil, nil
}

func handleRoutes(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	var rows []map[string]any
	err := sess.withClient(func(c *nx200.Client) error {
		var e error
		rows, e = getList(c, nx200.OIDRouterV4FWD)
		return e
	})
	if err != nil {
		return nil, nil, err
	}
	out := []any{}
	for _, r := range rows {
		out = append(out, pick(r, "alias", "destIPAddress", "destSubnetMask",
			"gatewayIPAddress", "interface", "enable", "status", "staticRoute", "stack"))
	}
	return textResult(map[string]any{"routes": out}), nil, nil
}

func handleFirewall(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	var fw map[string]any
	err := sess.withClient(func(c *nx200.Client) error {
		var e error
		fw, e = getObj(c, "DEV2_FIREWALL", "0,0,0,0,0,0")
		return e
	})
	if err != nil {
		return nil, nil, err
	}
	return textResult(map[string]any{"firewall": fw}), nil, nil
}

func handleSMS(_ context.Context, _ *mcp.CallToolRequest, in smsIn) (*mcp.CallToolResult, any, error) {
	box := strings.ToLower(in.Box)
	if box == "" {
		box = "inbox"
	}
	oid := map[string]string{
		"inbox":  "DEV2_LTE_SMS_INBOXMSGBOX",
		"unread": "DEV2_LTE_SMS_UNREADMSGBOX",
		"outbox": "DEV2_LTE_SMS_OUTBOXMSGBOX",
		"draft":  "DEV2_LTE_SMS_DRAFTMSGBOX",
	}[box]
	if oid == "" {
		return nil, nil, fmt.Errorf("unknown box %q (use inbox, unread, outbox or draft)", in.Box)
	}
	page := in.Page
	if page == "" {
		page = "0"
	}
	var env *nx200.ResponseEnvelope
	err := sess.withClient(func(c *nx200.Client) error {
		var e error
		env, e = c.Search(oid, map[string]interface{}{"pageNumber": page})
		return e
	})
	if err != nil {
		return nil, nil, err
	}
	var data any = json.RawMessage(env.Data)
	return textResult(map[string]any{"box": box, "page": page, "data": data}), nil, nil
}

type smsIn struct {
	Box  string `json:"box,omitempty" mcp:"box, which mailbox: inbox (default), unread, outbox or draft"`
	Page string `json:"page,omitempty" mcp:"page, page number as a string, default 0"`
}

// ---------------------------------------------------------------------------
// Write tools (registered only when NX200_ALLOW_WRITES=1)
// ---------------------------------------------------------------------------

type mutateIn struct {
	OID    string            `json:"oid" mcp:"oid, data-model OID (DEV2_...) or ACT_... operation id"`
	Fields map[string]string `json:"fields,omitempty" mcp:"fields, field values to write as key=value pairs, e.g. enable=0"`
}

func fieldsMap(in mutateIn) map[string]interface{} {
	m := map[string]interface{}{}
	for k, v := range in.Fields {
		m[k] = v
	}
	return m
}

func mutationResult(res *nx200.MutationResult) *mcp.CallToolResult {
	if res == nil {
		return textResult(map[string]any{"success": false, "error": "no result"})
	}
	return textResult(map[string]any{
		"success":   res.Success,
		"errorcode": res.ErrorCode,
		"raw":       res.Raw,
	})
}

func runMutation(fn func(c *nx200.Client) (*nx200.MutationResult, error)) (*mcp.CallToolResult, error) {
	var res *nx200.MutationResult
	err := sess.withClient(func(c *nx200.Client) error {
		var e error
		res, e = fn(c)
		return e
	})
	if err != nil {
		return nil, err
	}
	return mutationResult(res), nil
}

func handleSet(_ context.Context, _ *mcp.CallToolRequest, in mutateIn) (*mcp.CallToolResult, any, error) {
	res, err := runMutation(func(c *nx200.Client) (*nx200.MutationResult, error) {
		return c.Set(in.OID, fieldsMap(in))
	})
	return res, nil, err
}

func handleAdd(_ context.Context, _ *mcp.CallToolRequest, in mutateIn) (*mcp.CallToolResult, any, error) {
	res, err := runMutation(func(c *nx200.Client) (*nx200.MutationResult, error) {
		return c.Add(in.OID, fieldsMap(in))
	})
	return res, nil, err
}

func handleDel(_ context.Context, _ *mcp.CallToolRequest, in mutateIn) (*mcp.CallToolResult, any, error) {
	res, err := runMutation(func(c *nx200.Client) (*nx200.MutationResult, error) {
		return c.Del(in.OID, fieldsMap(in))
	})
	return res, nil, err
}

func handleOp(_ context.Context, _ *mcp.CallToolRequest, in mutateIn) (*mcp.CallToolResult, any, error) {
	res, err := runMutation(func(c *nx200.Client) (*nx200.MutationResult, error) {
		return c.Operate(in.OID, fieldsMap(in))
	})
	return res, nil, err
}

// wifiSetIn targets one or more WiFi AP rows by a match criterion.
type wifiSetIn struct {
	Match    string            `json:"match" mcp:"match, substring matched case-insensitively against SSID name, alias or AP type (primary/guest)"`
	Fields   map[string]string `json:"fields" mcp:"fields, AP fields to set as key=value pairs, e.g. enable=1 or isolationEnable=1"`
	SSIDName string            `json:"ssidName,omitempty" mcp:"ssidName, optional new network name to set on matched SSIDs"`
}

func handleWiFiSet(_ context.Context, _ *mcp.CallToolRequest, in wifiSetIn) (*mcp.CallToolResult, any, error) {
	if in.Match == "" {
		return nil, nil, fmt.Errorf("match is required (ssid name, alias, or primary/guest)")
	}
	if len(in.Fields) == 0 && in.SSIDName == "" {
		return nil, nil, fmt.Errorf("nothing to set: provide fields and/or ssidName")
	}

	changed, results := []string{}, []any{}
	err := sess.withClient(func(c *nx200.Client) error {
		ssids, e := getList(c, "DEV2_WIFI_SSID")
		if e != nil {
			return e
		}
		aps, e := getList(c, "DEV2_WIFI_AP")
		if e != nil {
			return e
		}
		match := strings.ToLower(in.Match)

		// Match SSID rows by network name; AP rows by alias or type.
		for i, s := range ssids {
			name, _ := s["SSIDName"].(string)
			if !strings.Contains(strings.ToLower(name), match) {
				continue
			}
			if in.SSIDName != "" && name != in.SSIDName {
				fields := map[string]interface{}{"SSIDName": in.SSIDName}
				if st, ok := s["stack"].(string); ok {
					fields["stack"] = st
				}
				res, e := c.Set("DEV2_WIFI_SSID", fields)
				results = append(results, map[string]any{"target": name, "action": "rename", "result": mutationFields(res), "err": errStr(e)})
				if e == nil {
					changed = append(changed, name)
				}
			}
			// Apply AP-level fields via the AP row with the same index.
			if len(in.Fields) > 0 && i < len(aps) {
				ap := aps[i]
				fields := fieldsMap(mutateIn{Fields: in.Fields})
				if st, ok := ap["stack"].(string); ok {
					fields["stack"] = st
				}
				res, e := c.Set("DEV2_WIFI_AP", fields)
				results = append(results, map[string]any{"target": name, "action": "ap-fields", "result": mutationFields(res), "err": errStr(e)})
				if e == nil {
					changed = append(changed, name)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return textResult(map[string]any{"matched": changed, "results": results}), nil, nil
}

func mutationFields(res *nx200.MutationResult) map[string]any {
	if res == nil {
		return nil
	}
	return map[string]any{"success": res.Success, "errorcode": res.ErrorCode}
}

func errStr(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

// rebootIn requires an explicit confirmation string.
type rebootIn struct {
	Confirm string `json:"confirm" mcp:"confirm, must be exactly \"reboot\" to proceed"`
}

func handleReboot(_ context.Context, _ *mcp.CallToolRequest, in rebootIn) (*mcp.CallToolResult, any, error) {
	if in.Confirm != "reboot" {
		return nil, nil, fmt.Errorf("confirmation required: pass {\"confirm\":\"reboot\"} — all connections will drop for a minute or two")
	}
	res, err := runMutation(func(c *nx200.Client) (*nx200.MutationResult, error) {
		return c.Operate("ACT_OP_REBOOT", nil)
	})
	return res, nil, err
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

func main() {
	if pass == "" {
		fmt.Fprintln(os.Stderr, "NX200_PASS not set; refusing to start")
		os.Exit(2)
	}

	if os.Getenv("NX200_ALLOW_WRITES") == "1" {
		sess.allowWrites = true
	}

	server := mcp.NewServer(&mcp.Implementation{
		Name:    "nx200-router",
		Version: "0.3.0",
	}, nil)

	// --- read tools ---
	mcp.AddTool(server, &mcp.Tool{
		Name:        "router_status",
		Description: "Router at-a-glance: model, uptime, CPU, LTE WAN (IP, DNS, signal, registration, unread SMS), interfaces, firewall level, time.",
	}, handleStatus)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "wifi_list",
		Description: "All WiFi networks and radios: SSID names, enabled/disabled, band, primary/guest/multi-SSID type, channel, bandwidth, standards.",
	}, handleWiFiList)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "clients_list",
		Description: "Connected clients: wired and wireless devices with hostnames, IPs, MACs, speeds.",
	}, handleClients)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "routes_list",
		Description: "IPv4 static routes / forwarding table entries.",
	}, handleRoutes)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "firewall_get",
		Description: "Firewall configuration: level, SPI, URL/port filtering flags.",
	}, handleFirewall)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "sms_list",
		Description: "List SMS messages from a mailbox: inbox (default), unread, outbox or draft, paginated.",
	}, handleSMS)

	// --- write tools ---
	if sess.allowWrites {
		mcp.AddTool(server, &mcp.Tool{
			Name:        "wifi_set",
			Description: "Change WiFi networks: enable/disable, isolation, or rename by matching SSID name, alias or type (primary/guest). Apply to matched rows.",
		}, handleWiFiSet)
		mcp.AddTool(server, &mcp.Tool{
			Name:        "router_set",
			Description: "Generic write: set fields on a data-model object (escape hatch). DANGEROUS: can disrupt connectivity.",
		}, handleSet)
		mcp.AddTool(server, &mcp.Tool{
			Name:        "router_add",
			Description: "Generic write: add an entry to a table (escape hatch). DANGEROUS.",
		}, handleAdd)
		mcp.AddTool(server, &mcp.Tool{
			Name:        "router_del",
			Description: "Generic write: delete table entries (escape hatch). DANGEROUS.",
		}, handleDel)
		mcp.AddTool(server, &mcp.Tool{
			Name:        "router_op",
			Description: "Trigger a router operation by ACT_* id (escape hatch), e.g. ACT_UPDATE_MAPINFO. DANGEROUS for reboot/reset variants.",
		}, handleOp)
		mcp.AddTool(server, &mcp.Tool{
			Name:        "router_reboot",
			Description: "Reboot the router. Requires {\"confirm\":\"reboot\"}. Drops all connections.",
		}, handleReboot)
	}

	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}
