package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	for _, a := range os.Args[1:] {
		p := a[strings.LastIndex(a, ":")+1:]
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 6 * time.Second}, "tcp", a, &tls.Config{InsecureSkipVerify: true, ServerName: "lab.test"})
		if err != nil {
			fmt.Println("R", p, "NO", err)
			continue
		}
		fmt.Println("R", p, "OK")
		c.Close()
	}
}
