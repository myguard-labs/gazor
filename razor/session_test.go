package razor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// scriptedServer is a razor server that logs every message it gets. answer
// returns the raw reply; it sees only what a test cares about, because greeting,
// state and login are handled here.
type scriptedServer struct {
	addr  string
	state string // reply to a=g&pm=state

	mu  sync.Mutex
	got []string
}

const testState = "-se=88&ac=50&bql=50&bqs=128&dre=4\r\n.\r\n"

func newScriptedServer(t *testing.T, state string, answer func(msg string) string) *scriptedServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &scriptedServer{addr: ln.Addr().String(), state: state}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, answer)
		}
	}()
	return s
}

func (s *scriptedServer) serve(conn net.Conn, answer func(string) string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	_, _ = conn.Write([]byte("sn=C&srl=1&ep4=7542-10\r\n"))
	for {
		msg, err := br.ReadString('\n')
		for err == nil && msg[0] == '-' && !strings.HasSuffix(msg, "\r\n.\r\n") {
			var line string
			line, err = br.ReadString('\n')
			msg += line
		}
		if err != nil || msg == "a=q\r\n" {
			return
		}
		s.mu.Lock()
		s.got = append(s.got, msg)
		s.mu.Unlock()
		var reply string
		switch f := parsesis(msg); {
		case f["pm"] == "state":
			reply = s.state
		case f["a"] == "ai":
			reply = "achal=0123456789abcdef\r\n"
		case f["a"] == "auth":
			iv1, iv2 := xorKey("secret")
			reply = "res=0\r\n"
			if f["aresp"] == hmacSHA1("0123456789abcdef", iv1, iv2) {
				reply = "res=1\r\n"
			}
		default:
			reply = answer(msg)
		}
		if reply == "" {
			return // drop the connection
		}
		if _, err := conn.Write([]byte(reply)); err != nil {
			return
		}
	}
}

// sent returns the logged messages that contain sub.
func (s *scriptedServer) sent(sub string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, m := range s.got {
		if strings.Contains(m, sub) {
			out = append(out, m)
		}
	}
	return out
}

func (s *scriptedServer) client() *Client {
	return &Client{
		Server: s.addr, Timeout: 5 * time.Second, Log: func(string) {},
		Ident: &Identity{User: "me", Pass: "secret"},
	}
}

// reply answers every query of a batch with the same row.
func reply(msg, row string) string {
	return "-" + strings.Repeat(row+"\r\n", batchRows(msg)) + ".\r\n"
}

const urlMail = "Subject: x\n\nBuy cheap pills now at http://pills.example.com/deal and save.\n"

// linkMail names n different hosts, on one line: Razor skips links on lines between
// the first one and the last.
func linkMail(n int) []byte {
	var b strings.Builder
	b.WriteString("Subject: x\n\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "http://host%d-shop.com/ ", i)
	}
	return []byte(b.String())
}

func countQueries(msgs []string) int {
	n := 0
	for _, m := range msgs {
		n += batchRows(m)
	}
	return n
}

// --- check ---

func TestCheckVerdicts(t *testing.T) {
	for name, c := range map[string]struct {
		row  string
		spam bool
		fail bool
	}{
		"listed":           {"p=1&cf=99", true, false},
		"listed, no cf":    {"p=1", true, false},
		"low confidence":   {"p=1&cf=10", false, false},
		"contested":        {"p=1&cf=99&ct=1", false, false},
		"not listed":       {"p=0", false, false},
		"server error":     {"err=500", false, true},
		"no answer in row": {"foo=bar", false, true},
	} {
		s := newScriptedServer(t, testState, func(m string) string { return reply(m, c.row) })
		spam, err := s.client().Check([]byte(urlMail))
		if spam != c.spam || (err != nil) != c.fail {
			t.Errorf("%s: spam=%v err=%v, want spam=%v fail=%v", name, spam, err, c.spam, c.fail)
		}
	}
}

func TestCheckBadRowCount(t *testing.T) {
	for name, extra := range map[string]int{"one short": -1, "one extra": 1} {
		s := newScriptedServer(t, testState, func(m string) string {
			return "-" + strings.Repeat("p=0\r\n", batchRows(m)+extra) + ".\r\n"
		})
		if _, err := s.client().Check([]byte(urlMail)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCheckCutReplyIsAnError(t *testing.T) {
	s := newScriptedServer(t, testState, func(m string) string {
		if strings.HasPrefix(m, "-") {
			return strings.TrimSuffix(reply(m, "p=0"), ".\r\n") // no terminator
		}
		return ""
	})
	c := s.client()
	c.Timeout = 300 * time.Millisecond
	if _, err := c.Check([]byte(urlMail)); err == nil {
		t.Error("a reply without its terminator must not become a verdict")
	}
}

func TestCheckSignatureCap(t *testing.T) {
	s := newScriptedServer(t, testState, func(m string) string { return reply(m, "p=0") })
	spam, err := s.client().Check(linkMail(3 * maxQueries))
	if spam || !errors.Is(err, ErrIncomplete) {
		t.Errorf("spam=%v err=%v, want ErrIncomplete", spam, err)
	}
	if n := countQueries(s.sent("a=c")); n == 0 || n > maxQueries {
		t.Errorf("%d signatures asked, want 1..%d", n, maxQueries)
	}
	// Control: below the cap the answer is a plain "not listed".
	s = newScriptedServer(t, testState, func(m string) string { return reply(m, "p=0") })
	if spam, err := s.client().Check(linkMail(200)); spam || err != nil {
		t.Errorf("200 links: spam=%v err=%v", spam, err)
	}
	if n := countQueries(s.sent("a=c")); n != 201 { // 200 links and one VR4
		t.Errorf("200 links: %d signatures asked, want 201", n)
	}
}

func TestCheckStopsAtFirstHit(t *testing.T) {
	s := newScriptedServer(t, "-se=80&ac=50&bql=10&bqs=128\r\n.\r\n", func(m string) string { return reply(m, "p=1&cf=99") })
	// Two parts, so the first can be settled before the second is asked about.
	part := string(linkMail(40)[len("Subject: x\n\n"):])
	mail := "Content-Type: multipart/mixed; boundary=X\n\n--X\nContent-Type: text/plain\n\n" + part +
		"\n--X\nContent-Type: text/plain\n\n" + strings.ReplaceAll(part, "-shop", "-store") + "\n--X--\n"
	if spam, err := s.client().Check([]byte(mail)); !spam || err != nil {
		t.Fatalf("spam=%v err=%v", spam, err)
	}
	if n := countQueries(s.sent("a=c")); n != 40 {
		t.Errorf("%d signatures asked, want only the 40 of the first part", n)
	}
}

// A part is judged only when all its answers are in: a missing one could have
// said that the listing is contested.
func TestCheckHitInUnfinishedPartIsNoVerdict(t *testing.T) {
	for last, spam := range map[string]bool{"": false, "p=1&cf=99&ct=1": false, "p=1&cf=99": true} {
		batches := 0
		s := newScriptedServer(t, "-se=80&ac=50&bql=20&bqs=128\r\n.\r\n", func(m string) string {
			if batches++; batches == 1 {
				return reply(m, "p=1&cf=99")
			}
			if last == "" {
				return ""
			}
			return reply(m, last)
		})
		got, err := s.client().Check(linkMail(40))
		if got != spam || (err != nil) != (last == "") {
			t.Errorf("second batch %q: spam=%v err=%v, want spam=%v", last, got, err, spam)
		}
	}
}

func TestRepeatedPartsDoNotUseUpTheLimit(t *testing.T) {
	s := newScriptedServer(t, testState, func(m string) string { return reply(m, "p=0") })
	part := "\n--X\nContent-Type: text/plain\n\nBuy cheap pills now at http://pills.example.com/deal and save.\n"
	mail := "Content-Type: multipart/mixed; boundary=X\n" + strings.Repeat(part, 700) + "\n--X--\n"
	if spam, err := s.client().Check([]byte(mail)); spam || err != nil {
		t.Errorf("spam=%v err=%v: 1,400 signatures, but only two different ones", spam, err)
	}
}

func TestWhiplashHasNoLimit(t *testing.T) {
	if n := len(Whiplash(string(linkMail(maxQueries + 10)))); n != maxQueries+10 {
		t.Errorf("%d signatures for %d hosts", n, maxQueries+10)
	}
}

// Two parts with the same 600 links hold 600 different signatures, well under the limit.
func TestRepeatedLinksDoNotUseUpTheLimit(t *testing.T) {
	s := newScriptedServer(t, "-se=80\r\nac=50\r\nbql=50\r\nbqs=128\r\n.\r\n", func(m string) string { return reply(m, "p=0") })
	_, links, _ := strings.Cut(string(linkMail(600)), "\n\n")
	part := "\n--X\nContent-Type: text/plain\n\n" + links + "\n"
	mail := "Content-Type: multipart/mixed; boundary=X\n" + strings.Repeat(part, 2) + "\n--X--\n"
	if spam, err := s.client().Check([]byte(mail)); spam || err != nil {
		t.Errorf("spam=%v err=%v", spam, err)
	}
	if n := countQueries(s.sent("a=c")); n != 600 {
		t.Errorf("%d signatures asked, want 600", n)
	}
}

func TestRevokeSendsEachSignatureOnceUpToTheLimit(t *testing.T) {
	var parts []string
	for _, name := range []string{"red", "red", "green", "blue", "white"} { // 2,400 different hosts
		_, links, _ := strings.Cut(string(linkMail(600)), "\n\n")
		parts = append(parts, "\n--X\nContent-Type: text/plain\n\n"+strings.ReplaceAll(links, "-shop", "-"+name)+"\n")
	}
	mail := "Content-Type: multipart/mixed; boundary=X\n" + strings.Join(parts, "") + "\n--X--\n"
	s := newScriptedServer(t, "-se=80\r\nac=50\r\nbql=50\r\nbqs=128\r\n.\r\n", func(m string) string { return reply(m, "res=1") })
	if err := s.client().Revoke([]byte(mail)); !errors.Is(err, ErrIncomplete) {
		t.Errorf("err = %v, want ErrIncomplete: some signatures stay reported", err)
	}
	// Each later part may add one signature past the limit.
	if n := countQueries(s.sent("a=revoke")); n < maxQueries || n > maxQueries+len(parts) {
		t.Errorf("%d signatures revoked, want about %d", n, maxQueries)
	}
}

func TestCheckAsksRepeatedSignatureOnce(t *testing.T) {
	s := newScriptedServer(t, testState, func(m string) string { return reply(m, "p=0") })
	part := "\n--X\nContent-Type: text/plain\n\nBuy cheap pills now at http://pills.example.com/deal and save.\n"
	mail := "Content-Type: multipart/mixed; boundary=X\n" + strings.Repeat(part, 30) + "\n--X--\n"
	if _, err := s.client().Check([]byte(mail)); err != nil {
		t.Fatal(err)
	}
	if n := countQueries(s.sent("a=c")); n != 2 {
		t.Errorf("%d signatures asked for 30 equal parts, want 2", n)
	}
}

func TestCheckTooManyPartsIsIncomplete(t *testing.T) {
	s := newScriptedServer(t, testState, func(m string) string { return reply(m, "p=0") })
	mail := "Content-Type: multipart/mixed; boundary=X\n" +
		strings.Repeat("\n--X\nContent-Type: text/plain\n\nthe same text in every single part of this mail\n", maxMimeParts+5) + "\n--X--\n"
	if _, err := s.client().Check([]byte(mail)); !errors.Is(err, ErrIncomplete) {
		t.Errorf("err = %v, want ErrIncomplete", err)
	}
}

func TestBadEp4IsNotAVerdict(t *testing.T) {
	for ep4, ok := range map[string]bool{"7542-10": true, "1-2-3": true, "bad": false, "bad-10": false, "7542-": false} {
		c := &Client{UseEngines: []int{4}, greeting: map[string]string{"ep4": ep4}, srvConf: map[string]string{"se": "8"}}
		c.computeServerConf()
		if c.engines[4] != ok {
			t.Errorf("ep4=%q: engine 4 enabled=%v, want %v", ep4, c.engines[4], ok)
		}
	}
}

func TestCheckRejectsBadMinCf(t *testing.T) {
	for v, ok := range map[string]bool{"": true, "ac": true, "ac+10": true, "ac - 5": true, "70": true, "ac+ten": false, "high": false} {
		if err := (&Client{MinCf: v}).checkMinCf(); (err == nil) != ok {
			t.Errorf("MinCf %q: err=%v, want ok=%v", v, err, ok)
		}
	}
}

// --- time limits ---

func TestCancelInterruptsRead(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	s := newScriptedServer(t, testState, func(string) string { <-block; return "" })
	c := s.client()
	c.Timeout = 20 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.CheckContext(ctx, []byte(urlMail))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("cancel took %s", d)
	}
}

// silentListener accepts connections and never says anything.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	return ln.Addr().String()
}

func TestSilentServerDoesNotUseWholeBudget(t *testing.T) {
	good := newScriptedServer(t, testState, func(m string) string { return reply(m, "p=0") })
	for name, first := range map[string]string{"refuses": "127.0.0.1:1", "says nothing": silentListener(t)} {
		t.Run(name, func(t *testing.T) {
			disc := newScriptedServer(t, "", func(string) string {
				return "-csl=?\r\n" + first + "\r\n" + good.addr + "\r\n.\r\n"
			})
			c := good.client()
			c.Timeout = 2 * time.Second
			c.Server, c.Discoveries = "", []string{first, disc.addr}
			if _, err := c.Check([]byte(urlMail)); err != nil {
				t.Errorf("failover: %v", err)
			}
		})
	}
}

func TestDiscoveryCacheKeyHasPort(t *testing.T) {
	good := newScriptedServer(t, testState, func(m string) string { return reply(m, "p=0") })
	for i := 0; i < 2; i++ { // two services on one host, told apart by port only
		disc := newScriptedServer(t, "", func(string) string { return "-csl=?\r\n" + good.addr + "\r\n.\r\n" })
		host, port, _ := net.SplitHostPort(disc.addr)
		c := good.client()
		c.Server, c.Discovery = "", host
		if _, err := fmt.Sscan(port, &c.Port); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Check([]byte(urlMail)); err != nil {
			t.Fatal(err)
		}
		if n := len(disc.sent("pm=csl")); n != 1 {
			t.Errorf("discovery service %d was asked %d times, want 1", i, n)
		}
	}
}

func TestDiscoveryListIsCapped(t *testing.T) {
	disc := newScriptedServer(t, "", func(string) string {
		var b strings.Builder
		for i := 0; i < 500; i++ {
			fmt.Fprintf(&b, "h%d.example\r\n", i)
		}
		return "-csl=?\r\n" + b.String() + ".\r\n"
	})
	c := disc.client()
	c.Discovery = disc.addr
	c.beginOp(context.Background())
	got, err := c.discover("catalogue")
	if err != nil || len(got) != maxServers {
		t.Errorf("%d servers, err %v, want %d", len(got), err, maxServers)
	}
}

func TestDiscCacheDropsExpired(t *testing.T) {
	discMu.Lock()
	discCache["old"] = discEntry{exp: time.Now().Add(-time.Second)}
	discMu.Unlock()
	discCachePut("new", []string{"s"})
	defer discCacheDel("new")
	discMu.Lock()
	defer discMu.Unlock()
	if _, ok := discCache["old"]; ok {
		t.Error("expired entry is still held")
	}
}

// --- report and revoke ---

func TestReport(t *testing.T) {
	first := func(row string) func(string) string {
		return func(m string) string {
			if strings.Contains(m, "&message=*") {
				return "res=1\r\n"
			}
			return reply(m, row)
		}
	}
	for name, c := range map[string]struct {
		state   string
		answer  func(string) string
		uploads int
		fail    bool
	}{
		"already known":       {testState, first("res=1"), 0, false},
		"wanted and accepted": {testState, first("err=230"), 1, false},
		"refused":             {testState, first("res=0"), 0, true},
		"server error":        {testState, first("err=500"), 0, true},
		"asks for the mail again": {testState, func(m string) string {
			if strings.Contains(m, "&message=*") {
				return "err=230\r\n"
			}
			return reply(m, "err=230")
		}, 1, true},
		"no engines":        {"-se=0&dre=4\r\n.\r\n", first("res=1"), 0, true},
		"report engine off": {"-se=80&dre=4\r\n.\r\n", first("res=1"), 0, true},
	} {
		s := newScriptedServer(t, c.state, c.answer)
		err := s.client().Report([]byte(urlMail))
		if (err != nil) != c.fail {
			t.Errorf("%s: err=%v, want fail=%v", name, err, c.fail)
		}
		up := s.sent("&message=*")
		if len(up) != c.uploads {
			t.Errorf("%s: %d uploads, want %d", name, len(up), c.uploads)
		}
		for _, u := range up {
			if !strings.Contains(u, "pills.example.com") {
				t.Errorf("%s: upload lacks the message text: %q", name, u)
			}
		}
	}
}

func TestReportUploadsOnlyWantedParts(t *testing.T) {
	n := 0
	s := newScriptedServer(t, testState, func(m string) string {
		if n++; n == 1 {
			return "-res=1\r\nerr=230\r\n.\r\n"
		}
		return "res=1\r\n"
	})
	mail := "Content-Type: multipart/mixed; boundary=X\n\n--X\nContent-Type: text/plain\n\n" + strings.Repeat("already known text ", 20) +
		"\n--X\nContent-Type: text/plain\n\n" + strings.Repeat("wanted words here ", 20) + "\n--X--\n"
	if err := s.client().Report([]byte(mail)); err != nil {
		t.Fatal(err)
	}
	up := s.sent("&message=*")
	if len(up) != 1 || !strings.Contains(up[0], "wanted words") || strings.Contains(up[0], "already known") {
		t.Errorf("uploads = %q", up)
	}
}

func TestReportCannotInjectCommands(t *testing.T) {
	s := newScriptedServer(t, testState, func(m string) string {
		if strings.Contains(m, "&message=*") {
			return "res=1\r\n"
		}
		return reply(m, "err=230")
	})
	for name, mail := range map[string]string{
		"header": "Subject: x\r\n.\r\na=revoke&e=4&s=injected\r\nX-Rest: y\r\n\r\n" + strings.Repeat("plain body text ", 20) + "\r\n",
		"body":   "Subject: x\r\n\r\n" + strings.Repeat("plain body text ", 20) + "\r\n.\r\na=revoke&e=4&s=injected\r\n",
	} {
		if err := s.client().Report([]byte(mail)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, m := range s.sent("injected") {
			if strings.HasPrefix(m, "a=revoke") {
				t.Errorf("%s: the server read a command from the mail: %q", name, m)
			}
		}
	}
}

func TestReportWrongPassword(t *testing.T) {
	s := newScriptedServer(t, testState, func(m string) string { return reply(m, "res=1") })
	c := s.client()
	c.Ident.Pass = "wrong"
	if err := c.Report([]byte(urlMail)); err == nil {
		t.Error("a failed login must fail the report")
	}
	if got := s.sent("a=r&"); len(got) != 0 {
		t.Errorf("sent %q after a failed login", got)
	}
}

func TestRevoke(t *testing.T) {
	for row, ok := range map[string]bool{"res=1": true, "res=0": false, "err=230": false, "err=500": false} {
		s := newScriptedServer(t, testState, func(m string) string { return reply(m, row) })
		if err := s.client().Revoke([]byte(urlMail)); (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", row, err, ok)
		}
		if n := countQueries(s.sent("a=revoke")); n != 2 {
			t.Errorf("%s: %d signatures revoked, want 2", row, n)
		}
	}
	// The live service takes URL signatures only, so this mail has nothing to send.
	s := newScriptedServer(t, "-se=80&dre=8\r\n.\r\n", func(m string) string { return reply(m, "res=1") })
	noURL := []byte("Subject: x\n\nplain words without any link\n")
	if err := s.client().Revoke(noURL); !errors.Is(err, errNothingToSend) {
		t.Errorf("revoke without a link: err = %v", err)
	}
	if err := s.client().Report(noURL); !errors.Is(err, errNothingToSend) {
		t.Errorf("report without a link: err = %v", err)
	}
}

// --- registration ---

func TestRegisterRejectsUnusableIdentity(t *testing.T) {
	for name, c := range map[string]struct {
		reply string
		ok    bool
	}{
		"good":        {"res=1&user=u&pass=p\r\n", true},
		"no password": {"res=1&user=u\r\n", false},
		"newline":     {"res=1&user=u%0AGAZOR_PASS%3Dx&pass=p\r\n", false},
		"escape code": {"res=1&user=u%1b[2J&pass=p\r\n", false},
		"spaces":      {"res=1&user=u&pass=%20p\r\n", false},
		"refused":     {"res=0\r\n", false},
	} {
		s := newScriptedServer(t, testState, func(string) string { return c.reply })
		if id, err := s.client().Register("", ""); (err == nil) != c.ok {
			t.Errorf("%s: id=%v err=%v, want ok=%v", name, id, err, c.ok)
		}
	}
}

func TestConcurrentIdentitySavesKeepAll(t *testing.T) {
	home := t.TempDir()
	const n = 8
	var wg sync.WaitGroup
	paths := make([]string, n)
	for i := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := WriteIdentityFile(home, "", Identity{User: "same", Pass: fmt.Sprint("p", i)})
			if err != nil {
				t.Error(err)
			}
			paths[i] = p
		}()
	}
	wg.Wait()
	seen := map[string]bool{}
	for i, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil || seen[p] || !strings.Contains(string(b), fmt.Sprint("pass=p", i)) {
			t.Errorf("save %d: path %q holds %q, err %v", i, p, b, err)
		}
		seen[p] = true
	}
	if left, _ := filepath.Glob(filepath.Join(home, ".identity-*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// TestCapWithOriglen pins perl's s/([^\n]+)$//s: "$" also matches before a final
// newline, so a cut right behind a line still removes that line's text.
func TestCapWithOriglen(t *testing.T) {
	hdr := []byte("A: 1\nBB: 22\nCCC: 333\n") // "F: 21\n" goes in front
	for max, want := range map[int]string{
		99: "F: 21\nA: 1\nBB: 22\nCCC: 333\n",
		20: "F: 21\nA: 1\nBB: 22\n",
		19: "F: 21\nA: 1\nBB: 22\n",
		18: "F: 21\nA: 1\n\n",
		17: "F: 21\nA: 1\n",
	} {
		if got := string(capWithOriglen(hdr, "F", max)); got != want {
			t.Errorf("max %d: %q, want %q", max, got, want)
		}
	}
}

// --- batch decoding ---

func TestFromBatchedQueryLimits(t *testing.T) {
	keys := func(n int) string { return "-a=?" + strings.Repeat("&k=1", n-1) + "\r\n" }
	for name, c := range map[string]struct {
		in  string
		max int
		ok  bool
	}{
		"rows at limit":    {"-a=?\r\n1\r\n2\r\n.\r\n", 2, true},
		"rows over limit":  {"-a=?\r\n1\r\n2\r\n3\r\n.\r\n", 2, false},
		"plain at limit":   {"-p=0\r\np=1\r\n.\r\n", 2, true},
		"plain over limit": {"-p=0\r\np=1\r\np=0\r\n.\r\n", 2, false},
		"keys at limit":    {keys(maxReplyKeys) + "1\r\n.\r\n", 2, true},
		"keys over limit":  {keys(maxReplyKeys+1) + "1\r\n.\r\n", 2, false},
		"keys in a row":    {"-a=1\r\nb=1" + strings.Repeat("&b=1", maxReplyKeys) + "\r\n.\r\n", 9, false},
		"unterminated row": {"-a=?\r\n1\r\n2\r\n3", 2, false},
		"empty rows count": {"-a=?\r\n" + strings.Repeat("\r\n", 50) + ".\r\n", 2, false},
	} {
		if _, err := fromBatchedQuery(c.in, c.max); (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, c.ok)
		}
	}
}

// FuzzFromBatchedQuery checks that a hostile reply cannot expand past its limits.
func FuzzFromBatchedQuery(f *testing.F) {
	f.Add("-p=?&cf=?\r\n1,99\r\n0,0\r\n.\r\n", 2)
	f.Add("-a=1&message=*\r\nbody\r\n.\r\n", 1)
	f.Add("p=0\r\n", 1)
	f.Add("-csl=?\r\nhost\r\n.\r\n", 9)
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 1 || max > maxInfoRows {
			return
		}
		rows, err := fromBatchedQuery(s, max)
		if err != nil {
			return
		}
		if len(rows) > max+1 { // the "-a=1" form holds a row in the first line
			t.Fatalf("%d rows for a limit of %d", len(rows), max)
		}
		for _, r := range rows {
			if len(r) > maxReplyKeys {
				t.Fatalf("%d keys in a row", len(r))
			}
		}
	})
}
