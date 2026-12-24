// Package protocol defines the native tool/result types shared by the host
// executor and the MCP mapping. Derived from soren-labs/rmc (MIT); the
// Hub/node wire protocol was removed in this fork.
package protocol

import "encoding/json"

var Version = "0.1.0"

const MaxMessageBytes = 4 << 20

type Tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	ReadOnly    bool
}

type Image struct {
	MIMEType string `json:"mime_type"`
	Data     []byte `json:"data"`
}

type Result struct {
	Data  json.RawMessage `json:"data,omitempty"`
	Image *Image          `json:"image,omitempty"`
	Error string          `json:"error,omitempty"`
}

func JSONResult(value any) Result {
	b, err := json.Marshal(value)
	if err != nil {
		return Result{Error: err.Error()}
	}
	return Result{Data: b}
}

type Device struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Username string `json:"username"`
	UID      string `json:"uid"`
	EUID     string `json:"euid,omitempty"`
	Home     string `json:"home"`
	Version  string `json:"version"`
	Online   bool   `json:"online"`
}
