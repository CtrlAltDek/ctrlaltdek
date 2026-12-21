//go:build linux

package launcher

// ApexManagerRequest and ApexManagerResponse are the bounded local protocol
// between the broker and its root-owned socket-activated helper.
type ApexManagerRequest struct {
	Operation string   `json:"operation"`
	Unit      string   `json:"unit"`
	Args      []string `json:"args,omitempty"`
	PID       int      `json:"pid,omitempty"`
	UID       uint32   `json:"uid,omitempty"`
}

type ApexManagerResponse struct {
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
}
