package razor

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wireStep is one message of a recorded session.
type wireStep struct {
	client bool
	data   string
}

// wireSession is a session of the real razor-agents, see testdata/gen_wire.pl.
type wireSession struct {
	op, mail, sig string
	exit          int
	steps         []wireStep
}

func readWireSession(t *testing.T, path string) wireSession {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := wireSession{exit: -1}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		key, val, _ := strings.Cut(line, " ")
		switch key {
		case "op":
			s.op = val
		case "mail":
			s.mail = val
		case "sig":
			s.sig = val
		case "exit":
			s.exit, err = strconv.Atoi(val)
		case "<", ">":
			val, err = strconv.Unquote(val)
			s.steps = append(s.steps, wireStep{key == ">", val})
		default:
			t.Fatalf("%s: unknown line %q", path, line)
		}
		if err != nil {
			t.Fatalf("%s: %q: %v", path, line, err)
		}
	}
	if s.exit < 0 || len(s.steps) == 0 {
		t.Fatalf("%s: incomplete session", path)
	}
	return s
}

// readWireMessage reads one client message: a line, or a "-" batch up to its lone dot.
func readWireMessage(br *bufio.Reader) (string, error) {
	msg, err := br.ReadString('\n')
	for err == nil && msg[0] == '-' && !strings.HasSuffix(msg, "\r\n.\r\n") {
		var line string
		line, err = br.ReadString('\n')
		msg += line
	}
	return msg, err
}

// replay plays the server side of steps for one connection and returns what the
// client sent, up to the end of the connection or the first unexpected message.
func replay(ln net.Listener, steps []wireStep) <-chan []string {
	done := make(chan []string, 1)
	go func() {
		var got []string
		defer func() { done <- got }()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(conn)
		for _, st := range steps {
			if !st.client {
				if _, err := conn.Write([]byte(st.data)); err != nil {
					return
				}
				continue
			}
			msg, err := readWireMessage(br)
			if msg != "" {
				got = append(got, msg)
			}
			if err != nil || msg != st.data {
				return
			}
		}
		if msg, _ := readWireMessage(br); msg != "" {
			got = append(got, msg) // more than the reference sends
		}
	}()
	return done
}

// TestWireTranscripts holds gazor to the recorded sessions of the real
// razor-check, razor-report, razor-revoke and razor-admin: byte for byte the same
// messages in the same order, and the same outcome.
func TestWireTranscripts(t *testing.T) {
	files, err := filepath.Glob("testdata/wire/*.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no recorded sessions (%v)", err)
	}
	// How gazor names itself is the only difference; one header counts the name too.
	names := strings.NewReplacer(
		"cv=2.84", "cv="+razorVersion,
		"registrar=Razor-Agents%20v2.84", "registrar="+agentName,
		"X-Razor2-Agent: Razor-Agents v2.84", "X-Razor2-Agent: "+agentName+" v"+razorVersion,
		"Origlen-Header: 4133\n", "Origlen-Header: 4126\n",
	)
	for _, path := range files {
		t.Run(strings.TrimSuffix(filepath.Base(path), ".txt"), func(t *testing.T) {
			s := readWireSession(t, path)
			var want []string
			for i := range s.steps {
				if s.steps[i].client {
					s.steps[i].data = names.Replace(s.steps[i].data)
					want = append(want, s.steps[i].data)
				}
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			sent := replay(ln, s.steps)
			c := &Client{
				Server: ln.Addr().String(), Timeout: 5 * time.Second, Log: func(string) {},
				Ident: &Identity{User: "me@example.com", Pass: "secret"},
			}
			var mail []byte
			if s.mail != "" {
				if mail, err = os.ReadFile("testdata/" + s.mail); err != nil {
					t.Fatal(err)
				}
			}
			exit := 0
			switch s.op {
			case "check":
				var spam bool
				if s.sig == "" {
					spam, err = c.Check(mail)
				} else {
					f := append(strings.Fields(s.sig), "") // engine, signature, ep4 for engine 4
					engine, _ := strconv.Atoi(f[0])
					spam, err = c.CheckSig(engine, f[1], f[2])
				}
				if !spam {
					exit = 1
				}
			case "report":
				err = c.Report(mail)
			case "revoke":
				err = c.Revoke(mail)
			case "register":
				var id *Identity
				if id, err = c.Register("me@example.com", "secret"); err == nil && *id != *c.Ident {
					t.Errorf("identity = %+v", *id)
				}
			default:
				t.Fatalf("unknown op %q", s.op)
			}
			if err != nil {
				t.Errorf("%s: %v", s.op, err)
			}
			if exit != s.exit {
				t.Errorf("exit = %d, razor-agents: %d", exit, s.exit)
			}
			got := <-sent
			for i := 0; i < max(len(got), len(want)); i++ {
				g, w := "(nothing)", "(nothing)"
				if i < len(got) {
					g = strconv.Quote(got[i])
				}
				if i < len(want) {
					w = strconv.Quote(want[i])
				}
				if g != w {
					t.Fatalf("message %d:\n got %s\nwant %s", i+1, g, w)
				}
			}
		})
	}
}
