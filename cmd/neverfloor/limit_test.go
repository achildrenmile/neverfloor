package main

import (
	"net"
	"testing"
	"time"
)

func TestOneAddressCannotTakeAllConnections(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := limit(inner, 100)
	defer l.Close()
	got := make(chan net.Conn, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			got <- c
		}
	}()
	dial := func(from string) {
		c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
	count := func() (n int) {
		for {
			select {
			case c := <-got:
				n++
				t.Cleanup(func() { c.Close() })
				if n == 1 {
					defer c.Close()
				}
			case <-time.After(200 * time.Millisecond):
				return n
			}
		}
	}
	for range 40 {
		dial("127.0.0.2")
	}
	if n := count(); n != perVisitor {
		t.Errorf("one address holds %d connections", n)
	}
	dial("127.0.0.3")
	dial("127.0.0.2") // one was closed, so there is room for one
	dial("127.0.0.2")
	if n := count(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}
