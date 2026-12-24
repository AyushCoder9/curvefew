package ssh

import (
	_ "embed"
	"encoding/json"
)

// Program is one real SSH client recorded in our lab.
type Program struct {
	Name   string `json:"name"`
	Family string `json:"family"`
	Shape  *Shape `json:"shape"`
}

//go:embed programs.json
var programs []byte

// Programs returns every recorded one.
func Programs() []Program {
	var out []Program
	if err := json.Unmarshal(programs, &out); err != nil {
		panic("programs.json is damaged: " + err.Error())
	}
	return out
}
