package nx200

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Operation codes for the request envelope.
const (
	OpGetList   = "gl"  // get list of table entries
	OpGetObject = "go"  // get object
	OpSearch    = "so"  // paginated search ("so" doubles as set-object)
	OpCGI       = "cgi" // call a CGI endpoint (oid = "/cgi/...")
	OpSet       = "so"  // set object fields
	OpAdd       = "ao"  // add object
	OpDel       = "do"  // delete object(s)
	OpOperate   = "op"  // trigger an operation, oid = "ACT_..."
)

// Client talks to a TP-Link Archer NX200 router over the encrypted
// /cgi_gdpr?9 protocol. Create one with NewClient, then call Login.
// A Client is safe for concurrent use; requests are serialised internally
// because the signed seq must stay consistent with the session.
type Client struct {
	baseURL string
	user    string
	pass    string

	http    *http.Client
	tokenID string

	mu          sync.Mutex
	aes         *aesCipher
	rsa         RSAKey
	hash        string // md5(user + password)
	seq         int64
	allowWrites bool
}

// NewClient creates a client pointed at the router (e.g. "https://192.168.1.1").
// TLS certificate verification is skipped (the router uses a self-signed cert).
func NewClient(baseURL, user, password string) (*Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(baseURL, "/")
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &Client{
		baseURL: base,
		user:    user,
		pass:    password,
		http:    &http.Client{Transport: tr, Jar: jar},
	}, nil
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

type requestEnvelope struct {
	Data      map[string]interface{} `json:"data,omitempty"`
	Operation string                 `json:"operation"`
	OID       string                 `json:"oid"`
	Ajax      *ajaxSpec              `json:"ajax,omitempty"`
}

type ajaxSpec struct {
	Async bool `json:"async,omitempty"`
}

// ResponseEnvelope is the decrypted reply. Data may be a JSON object
// (single object OIDs) or an array (table/list OIDs); RowKeys holds the
// per-row object keys when the router includes them.
type ResponseEnvelope struct {
	ErrorCode int             `json:"error_code"`
	KeyList   []string        `json:"key_list"`
	Data      json.RawMessage `json:"data"`
	RowKeys   []int           `json:"row_key_list,omitempty"`
}

// DataObject returns the data decoded as a single object, if it is one.
func (e *ResponseEnvelope) DataObject() (map[string]interface{}, bool) {
	var m map[string]interface{}
	if err := json.Unmarshal(e.Data, &m); err == nil && m != nil {
		return m, true
	}
	return nil, false
}

// DataArray returns the data decoded as an array of objects, if it is one.
func (e *ResponseEnvelope) DataArray() ([]map[string]interface{}, bool) {
	var a []map[string]interface{}
	if err := json.Unmarshal(e.Data, &a); err == nil && a != nil {
		return a, true
	}
	return nil, false
}

// ---------------------------------------------------------------------------
// Encrypted transport
// ---------------------------------------------------------------------------

// send encrypts plainReq, signs it, posts it to /cgi_gdpr?9, decrypts and
// returns the plaintext response. Caller must hold c.mu.
func (c *Client) send(plainReq string, isLogin bool) (string, error) {
	if c.aes == nil {
		return "", fmt.Errorf("nx200: not logged in")
	}

	// 1. Encrypt first: the signature covers the ciphertext length,
	//    exactly as Encryptor.AESEncrypt does in the router UI.
	body, err := c.aes.encrypt(plainReq)
	if err != nil {
		return "", err
	}

	// 2. Build the sign payload: RSA(key&iv&h&s) for login, RSA(h&s) after.
	signPayload := fmt.Sprintf("h=%s&s=%d", c.hash, c.seq+int64(len(body)))
	if isLogin {
		signPayload = c.aesKeyString() + "&" + signPayload
	}
	sign, err := c.rsa.rsaEncryptChunked(signPayload)
	if err != nil {
		return "", err
	}

	// 3. Wire format: "sign=<hex>\r\ndata=<base64>\r\n"
	wire := "sign=" + sign + "\r\ndata=" + body + "\r\n"

	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/cgi_gdpr?9", strings.NewReader(wire))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Referer", c.baseURL+"/")
	if c.tokenID != "" {
		req.Header.Set("TokenID", c.tokenID)
	}
	req.Header.Set("Accept", "*/*")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("nx200: http %d: %.200s", resp.StatusCode, string(raw))
	}

	plain, err := c.aes.decrypt(strings.TrimSpace(string(raw)))
	if err != nil {
		return "", fmt.Errorf("nx200: decrypting response: %w", err)
	}
	return plain, nil
}

// aesKeyString returns "key=<k>&iv=<v>". Caller must hold c.mu.
func (c *Client) aesKeyString() string {
	return "key=" + string(c.aes.key) + "&iv=" + string(c.aes.iv)
}

// call marshals the envelope, sends it and parses the response envelope.
// Caller must hold c.mu.
func (c *Client) call(env requestEnvelope) (*ResponseEnvelope, error) {
	plain, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	respPlain, err := c.send(string(plain)+"\r\n", false)
	if err != nil {
		return nil, err
	}
	var out ResponseEnvelope
	if err := json.Unmarshal([]byte(respPlain), &out); err != nil {
		return nil, fmt.Errorf("nx200: unexpected response: %w (got %.200s)", err, respPlain)
	}
	if out.ErrorCode != 0 {
		return &out, fmt.Errorf("nx200: %s %s: error_code=%d", env.Operation, env.OID, out.ErrorCode)
	}
	return &out, nil
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// Login performs the full handshake: fetch RSA params + seq, generate an
// AES session key, sign and send the login request, then scrape the
// per-session TokenID.
func (c *Client) Login() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// 1. RSA params and initial seq.
	parms, err := c.fetchGDPRParamsLocked()
	if err != nil {
		return fmt.Errorf("nx200: fetching RSA params: %w", err)
	}
	c.rsa = RSAKey{N: parms.NN, E: parms.EE}
	c.seq = parms.Seq
	c.hash = MD5Hex(c.user + c.pass)

	// 2. Fresh AES key for this session (mirrors encryptor.genAESKey()).
	key, iv := genAESKey()
	c.aes, err = newAESCipher(key, iv)
	if err != nil {
		return err
	}

	// 3. Login request, mirroring the web UI's doLogin():
	//    UserName and Passwd are base64, Action=1, LoginStatus=0.
	env := requestEnvelope{
		Operation: OpCGI,
		OID:       "/cgi/login",
		Data: map[string]interface{}{
			"UserName":    Base64UTF8(c.user),
			"Passwd":      Base64UTF8(c.pass),
			"Action":      "1",
			"LoginStatus": "0",
			"stack":       "0,0,0,0,0,0",
			"pstack":      "0,0,0,0,0,0",
		},
	}
	plain, err := json.Marshal(env)
	if err != nil {
		return err
	}
	respPlain, err := c.send(string(plain)+"\r\n", true)
	if err != nil {
		return fmt.Errorf("nx200: login request: %w", err)
	}

	// The router answers the login with a JS snippet, not JSON:
	//   $.ret=0;   -> success
	//   $.ret=71233; -> wrong password, etc.
	if !strings.Contains(respPlain, "$.ret=0") {
		return fmt.Errorf("nx200: login rejected: %s", strings.TrimSpace(respPlain))
	}

	// 4. Grab the per-session TokenID embedded in the main page.
	tok, err := c.fetchTokenIDLocked()
	if err != nil {
		return fmt.Errorf("nx200: fetching token: %w", err)
	}
	c.tokenID = tok

	return nil
}

type gdprParams struct {
	NN  string
	EE  string
	Seq int64
}

// fetchGDPRParamsLocked hits /cgi/getGDPRParm and parses the JS variables
// it returns (var nn=...; var ee=...; var seq=...;).
// Caller must hold c.mu.
func (c *Client) fetchGDPRParamsLocked() (gdprParams, error) {
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/cgi/getGDPRParm", nil)
	if err != nil {
		return gdprParams{}, err
	}
	req.Header.Set("Referer", c.baseURL+"/")
	req.Header.Set("Accept", "*/*")

	resp, err := c.http.Do(req)
	if err != nil {
		return gdprParams{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return gdprParams{}, err
	}
	txt := string(body)

	p := gdprParams{}
	if p.NN, err = jsVar(txt, "nn"); err != nil {
		return gdprParams{}, err
	}
	if p.EE, err = jsVar(txt, "ee"); err != nil {
		return gdprParams{}, err
	}
	seqStr, err := jsVar(txt, "seq")
	if err != nil {
		return gdprParams{}, err
	}
	p.Seq, err = strconv.ParseInt(seqStr, 10, 64)
	if err != nil {
		return gdprParams{}, fmt.Errorf("nx200: bad seq %q: %w", seqStr, err)
	}
	return p, nil
}

// fetchTokenIDLocked loads the router's main page and scrapes the
// var token="<32 hex chars>" embedded after login.
// Caller must hold c.mu.
func (c *Client) fetchTokenIDLocked() (string, error) {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+"/", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	re := regexp.MustCompile(`var\s+token\s*=\s*"([0-9a-fA-F]{8,64})"`)
	m := re.FindSubmatch(body)
	if m == nil {
		return "", fmt.Errorf("nx200: token not found in main page")
	}
	return string(m[1]), nil
}

// GetList fetches all entries of a table OID (e.g. "DEV2_IP_INTF").
func (c *Client) GetList(oid string) (*ResponseEnvelope, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.call(requestEnvelope{
		Data:      map[string]interface{}{"stack": "0,0,0,0,0,0", "pstack": "0,0,0,0,0,0"},
		Operation: OpGetList,
		OID:       oid,
	})
}

// GetObject fetches an object OID.
func (c *Client) GetObject(oid string, stack string) (*ResponseEnvelope, error) {
	if stack == "" {
		stack = "0,0,0,0,0,0"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.call(requestEnvelope{
		Data:      map[string]interface{}{"stack": stack, "pstack": "0,0,0,0,0,0"},
		Operation: OpGetObject,
		OID:       oid,
	})
}

// Search runs a paginated search (operation "so"), e.g. over
// DEV2_LTE_SMS_UNREADMSGBOX with pageNumber.
func (c *Client) Search(oid string, extra map[string]interface{}) (*ResponseEnvelope, error) {
	data := map[string]interface{}{"stack": "0,0,0,0,0,0", "pstack": "0,0,0,0,0,0"}
	for k, v := range extra {
		data[k] = v
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.call(requestEnvelope{
		Data:      data,
		Operation: OpSearch,
		OID:       oid,
	})
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

var jsVarRe = func(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^\s*var\s+` + name + `\s*=\s*"([^"]*)"\s*;`)
}

// jsVar extracts a quoted string variable from a JS-ish text body.
func jsVar(txt, name string) (string, error) {
	m := jsVarRe(name).FindStringSubmatch(txt)
	if m == nil {
		return "", fmt.Errorf("nx200: variable %q not found", name)
	}
	return m[1], nil
}

// Commonly used OIDs on the NX200 (TR-181-style names observed in the UI).
const (
	OIDIPIntf      = "DEV2_IP_INTF"
	OIDLTELinkCfg  = "DEV2_LTE_LINK_CFG"
	OIDLTEWanCfg   = "DEV2_LTE_WAN_CFG"
	OIDRouterV4FWD = "DEV2_ROUTER_V4FWD"
	OIDSMSInbox    = "DEV2_LTE_SMS_INBOXMSGBOX"
	OIDSMSUnread   = "DEV2_LTE_SMS_UNREADMSGBOX"
	OIDWifiCommon  = "DEV2_ADT_WIFI_COMMON"
)

// ---------------------------------------------------------------------------
// Write operations
// ---------------------------------------------------------------------------

// EnableWrites arms (or disarms) mutating operations. The MCP server and
// CLI gate this behind an explicit opt-in so reads stay safe by default.
// Caller must not race with in-flight calls.
func (c *Client) EnableWrites(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.allowWrites = enabled
}

// WritesEnabled reports whether mutating calls are allowed.
func (c *Client) WritesEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.allowWrites
}

// MutationResult is the outcome of a write. Write replies use a different
// shape from reads: {"success":true,"errorcode":0} plus optional data.
type MutationResult struct {
	Success   bool            `json:"success"`
	ErrorCode int             `json:"errorcode"`
	Data      json.RawMessage `json:"data,omitempty"`
	Raw       json.RawMessage `json:"-"`
}

// mutate sends a write envelope. Caller must hold c.mu.
func (c *Client) mutate(operation, oid string, fields map[string]interface{}) (*MutationResult, error) {
	if !c.allowWrites {
		return nil, fmt.Errorf("nx200: write operations disabled (call EnableWrites or set NX200_ALLOW_WRITES=1)")
	}
	data := map[string]interface{}{
		"stack":  "0,0,0,0,0,0",
		"pstack": "0,0,0,0,0,0",
	}
	for k, v := range fields {
		data[k] = v
	}
	env := requestEnvelope{Data: data, Operation: operation, OID: oid}
	plain, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	respPlain, err := c.send(string(plain)+"\r\n", false)
	if err != nil {
		return nil, err
	}
	res := &MutationResult{Raw: json.RawMessage(respPlain)}
	if err := json.Unmarshal([]byte(respPlain), res); err != nil {
		return nil, fmt.Errorf("nx200: unexpected write response: %w (got %.200s)", err, respPlain)
	}
	if !res.Success || res.ErrorCode != 0 {
		return res, fmt.Errorf("nx200: %s %s: success=%v errorcode=%d", operation, oid, res.Success, res.ErrorCode)
	}
	return res, nil
}

// Set writes fields to an object OID (operation "so").
func (c *Client) Set(oid string, fields map[string]interface{}) (*MutationResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mutate(OpSet, oid, fields)
}

// Add creates a new entry in a table OID (operation "ao").
func (c *Client) Add(oid string, fields map[string]interface{}) (*MutationResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mutate(OpAdd, oid, fields)
}

// Del removes entries from a table OID (operation "do"). The fields
// typically identify rows, e.g. {"__key": "1,2"} or {"keys": "..."}.
func (c *Client) Del(oid string, fields map[string]interface{}) (*MutationResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mutate(OpDel, oid, fields)
}

// Operate triggers an ACT_* operation (operation "op"), e.g.
// Operate("ACT_UPDATE_MAPINFO", nil).
func (c *Client) Operate(actOID string, fields map[string]interface{}) (*MutationResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mutate(OpOperate, actOID, fields)
}
