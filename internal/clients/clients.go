// Package clients holds the programs recorded in our own lab.
package clients

import (
	_ "embed"
	"encoding/json"
	"slices"

	"github.com/AyushCoder9/curvefew/internal/hello"
)

// Client is one real program and what it offers.
type Client struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	Family  string       `json:"family"`            // Python, Java, curl, ...
	Starter bool         `json:"starter,omitempty"` // in the short list for the demo
	Shape   *hello.Shape `json:"shape"`
}

//go:embed clients.json
var file []byte

// Starters returns the short list.
func Starters() []Client {
	return slices.DeleteFunc(Lab(), func(c Client) bool { return !c.Starter })
}

// Lab returns every recorded program.
func Lab() []Client {
	var out []Client
	if err := json.Unmarshal(file, &out); err != nil {
		panic("clients.json is damaged: " + err.Error())
	}
	return out
}
