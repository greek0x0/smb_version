// smb_version - get the Samba / SMB server version from a host.
//
// Speaks SMB1 directly over TCP (no smbclient, tcpdump, sudo or libraries):
//   1. NetBIOS node-status query (UDP 137) to learn the server's name
//   2. NetBIOS session request (port 139) or direct TCP (port 445)
//   3. SMB1 NEGOTIATE offering old dialects (LANMAN1.0 ... NT LM 0.12)
//   4. Anonymous SESSION_SETUP_ANDX -> server replies with NativeOS and
//      NativeLanMan, e.g. "Unix" / "Samba 2.2.1a"
//
// Every network operation has a hard deadline, so it never hangs.
//
// Usage: smb_version [-p 139,445] [-t 5] [-v] <host>
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

var (
	timeout time.Duration
	verbose bool
)

func vlog(format string, a ...interface{}) {
	if verbose {
		fmt.Fprintf(os.Stderr, "    [v] "+format+"\n", a...)
	}
}

// ---------------------------------------------------------------- NetBIOS --

// encodeNBName returns the first-level encoded NetBIOS name (34 bytes).
func encodeNBName(name string, suffix byte, pad byte) []byte {
	n := []byte(strings.ToUpper(name))
	if len(n) > 15 {
		n = n[:15]
	}
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = pad
	}
	copy(raw, n)
	raw[15] = suffix
	out := []byte{0x20}
	for _, b := range raw {
		out = append(out, 'A'+(b>>4), 'A'+(b&0x0f))
	}
	return append(out, 0x00)
}

type nbInfo struct {
	server    string
	workgroup string
}

// nodeStatus sends an NBSTAT query to UDP/137 and returns the server name.
func nodeStatus(host string) (*nbInfo, error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, "137"), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	q := []byte{0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	q = append(q, encodeNBName("*", 0x00, 0x00)...)
	q = append(q, 0x00, 0x21, 0x00, 0x01) // NBSTAT, IN
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	buf = buf[:n]
	vlog("NBSTAT reply %d bytes", n)

	// skip header (12) + answer name + type/class/ttl/rdlength (10)
	off := 12
	for off < len(buf) && buf[off] != 0 {
		if buf[off]&0xc0 == 0xc0 { // compression pointer
			off++
			break
		}
		off += int(buf[off]) + 1
	}
	off += 1 + 10
	if off >= len(buf) {
		return nil, errors.New("short NBSTAT reply")
	}
	count := int(buf[off])
	off++
	info := &nbInfo{}
	for i := 0; i < count && off+18 <= len(buf); i++ {
		name := strings.TrimRight(string(buf[off:off+15]), " \x00")
		suffix := buf[off+15]
		group := buf[off+16]&0x80 != 0
		vlog("  name %-15s <%02x> group=%v", name, suffix, group)
		if suffix == 0x20 && !group && info.server == "" {
			info.server = name
		}
		if suffix == 0x00 && group && info.workgroup == "" {
			info.workgroup = name
		}
		off += 18
	}
	return info, nil
}

// ------------------------------------------------------------- transport --

type smbConn struct {
	c net.Conn
}

func (s *smbConn) send(payload []byte) error {
	s.c.SetDeadline(time.Now().Add(timeout))
	hdr := []byte{0x00, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}
	_, err := s.c.Write(append(hdr, payload...))
	return err
}

func (s *smbConn) recv() ([]byte, error) {
	s.c.SetDeadline(time.Now().Add(timeout))
	for {
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(s.c, hdr); err != nil {
			return nil, err
		}
		l := int(hdr[1]&0x01)<<16 | int(hdr[2])<<8 | int(hdr[3])
		body := make([]byte, l)
		if _, err := io.ReadFull(s.c, body); err != nil {
			return nil, err
		}
		if hdr[0] == 0x85 { // keepalive
			continue
		}
		if hdr[0] != 0x00 {
			return nil, fmt.Errorf("unexpected NetBIOS packet type 0x%02x", hdr[0])
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "%s", hex.Dump(body))
		}
		return body, nil
	}
}

// dial opens a TCP connection; on 139 it also performs the NetBIOS session
// request, trying each candidate called-name until one is accepted.
func dial(host string, port int, names []string) (*smbConn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if port != 139 {
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		return &smbConn{c}, nil
	}
	var lastErr error
	for _, name := range names {
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(timeout))
		body := append(encodeNBName(name, 0x20, ' '), encodeNBName("SMBVERSION", 0x00, ' ')...)
		req := append([]byte{0x81, 0x00, byte(len(body) >> 8), byte(len(body))}, body...)
		if _, err := c.Write(req); err != nil {
			c.Close()
			lastErr = err
			continue
		}
		resp := make([]byte, 4)
		if _, err := io.ReadFull(c, resp); err != nil {
			c.Close()
			lastErr = err
			continue
		}
		l := int(resp[2])<<8 | int(resp[3])
		if l > 0 {
			io.CopyN(io.Discard, c, int64(l))
		}
		if resp[0] == 0x82 {
			vlog("NetBIOS session accepted with called name %q", name)
			return &smbConn{c}, nil
		}
		c.Close()
		lastErr = fmt.Errorf("NetBIOS session refused for name %q (0x%02x)", name, resp[0])
		vlog("%v", lastErr)
	}
	return nil, lastErr
}

// ------------------------------------------------------------------ SMB1 --

const (
	smbNegotiate    = 0x72
	smbSessionSetup = 0x73
	flags2Unicode   = 0x8000
)

var dialects = []string{
	"PC NETWORK PROGRAM 1.0",
	"MICROSOFT NETWORKS 1.03",
	"MICROSOFT NETWORKS 3.0",
	"LANMAN1.0",
	"Windows for Workgroups 3.1a",
	"LM1.2X002",
	"LANMAN2.1",
	"NT LM 0.12",
}

func smbHeader(cmd byte, uid uint16) []byte {
	h := make([]byte, 32)
	copy(h, []byte{0xff, 'S', 'M', 'B'})
	h[4] = cmd
	h[9] = 0x18                                // case-insensitive, canonical paths
	binary.LittleEndian.PutUint16(h[10:], 0x0001) // long names; no unicode, no ext-sec
	binary.LittleEndian.PutUint16(h[26:], 0xfeff) // PID
	binary.LittleEndian.PutUint16(h[28:], uid)
	binary.LittleEndian.PutUint16(h[30:], 1) // MID
	return h
}

type negResult struct {
	dialect    string
	wordCount  int
	sessionKey uint32
	domain     string
	server     string
	raw        []byte
}

func negotiate(s *smbConn) (*negResult, error) {
	var d bytes.Buffer
	for _, x := range dialects {
		d.WriteByte(0x02)
		d.WriteString(x)
		d.WriteByte(0x00)
	}
	pkt := smbHeader(smbNegotiate, 0)
	pkt = append(pkt, 0x00) // WordCount
	pkt = binary.LittleEndian.AppendUint16(pkt, uint16(d.Len()))
	pkt = append(pkt, d.Bytes()...)
	if err := s.send(pkt); err != nil {
		return nil, err
	}
	r, err := s.recv()
	if err != nil {
		return nil, err
	}
	if len(r) < 37 || !bytes.Equal(r[:4], []byte{0xff, 'S', 'M', 'B'}) {
		if len(r) >= 4 && bytes.Equal(r[:4], []byte{0xfe, 'S', 'M', 'B'}) {
			return nil, errors.New("server answered with SMB2 only")
		}
		return nil, errors.New("not an SMB1 reply (SMB1 likely disabled)")
	}
	if st := binary.LittleEndian.Uint32(r[5:]); st != 0 {
		return nil, fmt.Errorf("negotiate failed, NT status 0x%08x", st)
	}
	res := &negResult{raw: r}
	res.wordCount = int(r[32])
	words := r[33:]
	if len(words) < 2 {
		return nil, errors.New("short negotiate reply")
	}
	idx := int(binary.LittleEndian.Uint16(words))
	if idx == 0xffff || idx >= len(dialects) {
		return nil, errors.New("server rejected all SMB1 dialects")
	}
	res.dialect = dialects[idx]
	unicode := binary.LittleEndian.Uint16(r[10:])&flags2Unicode != 0
	if res.wordCount == 17 && len(words) >= 34 {
		res.sessionKey = binary.LittleEndian.Uint32(words[15:])
		// negotiate strings are unicode when CAP_UNICODE is set, with no pad
		if binary.LittleEndian.Uint32(words[19:])&0x4 != 0 {
			unicode = true
		}
		chLen := int(words[33])
		bOff := 33 + 34
		if bOff+2 <= len(r) {
			bc := int(binary.LittleEndian.Uint16(r[bOff:]))
			data := r[bOff+2:]
			if bc < len(data) {
				data = data[:bc]
			}
			if chLen <= len(data) {
				strs := splitStrings(data[chLen:], unicode, 0)
				if len(strs) > 0 {
					res.domain = strs[0]
				}
				if len(strs) > 1 {
					res.server = strs[1]
				}
			}
		}
	} else if res.wordCount == 13 && len(words) >= 26 {
		res.sessionKey = binary.LittleEndian.Uint32(words[14:])
	}
	return res, nil
}

type setupResult struct {
	nativeOS, nativeLM, domain string
	status                     uint32
	raw                        []byte
}

func sessionSetup(s *smbConn, neg *negResult, account string) (*setupResult, error) {
	var strs bytes.Buffer
	for _, x := range []string{account, "", "Unix", "Samba"} {
		strs.WriteString(x)
		strs.WriteByte(0)
	}
	pkt := smbHeader(smbSessionSetup, 0)
	var w []byte
	if neg.wordCount == 17 { // NT LM 0.12
		w = []byte{0xff, 0x00, 0x00, 0x00}
		w = binary.LittleEndian.AppendUint16(w, 0xffff) // MaxBufferSize
		w = binary.LittleEndian.AppendUint16(w, 2)      // MaxMpxCount
		w = binary.LittleEndian.AppendUint16(w, 0)      // VcNumber
		w = binary.LittleEndian.AppendUint32(w, neg.sessionKey)
		w = binary.LittleEndian.AppendUint16(w, 1) // OEM password len (1 null byte)
		w = binary.LittleEndian.AppendUint16(w, 0) // Unicode password len
		w = binary.LittleEndian.AppendUint32(w, 0) // reserved
		w = binary.LittleEndian.AppendUint32(w, 0) // capabilities
	} else { // LANMAN dialects
		w = []byte{0xff, 0x00, 0x00, 0x00}
		w = binary.LittleEndian.AppendUint16(w, 0xffff)
		w = binary.LittleEndian.AppendUint16(w, 2)
		w = binary.LittleEndian.AppendUint16(w, 0)
		w = binary.LittleEndian.AppendUint32(w, neg.sessionKey)
		w = binary.LittleEndian.AppendUint16(w, 1) // password len
		w = binary.LittleEndian.AppendUint32(w, 0) // reserved
	}
	pkt = append(pkt, byte(len(w)/2))
	pkt = append(pkt, w...)
	data := append([]byte{0x00}, strs.Bytes()...) // 1-byte null password
	pkt = binary.LittleEndian.AppendUint16(pkt, uint16(len(data)))
	pkt = append(pkt, data...)
	if err := s.send(pkt); err != nil {
		return nil, err
	}
	r, err := s.recv()
	if err != nil {
		return nil, err
	}
	if len(r) < 35 {
		return nil, errors.New("short session setup reply")
	}
	res := &setupResult{raw: r, status: binary.LittleEndian.Uint32(r[5:])}
	wc := int(r[32])
	bOff := 33 + wc*2
	if bOff+2 > len(r) {
		return res, nil
	}
	bc := int(binary.LittleEndian.Uint16(r[bOff:]))
	b := r[bOff+2:]
	if bc < len(b) {
		b = b[:bc]
	}
	unicode := binary.LittleEndian.Uint16(r[10:])&flags2Unicode != 0
	strs2 := splitStrings(b, unicode, bOff+2)
	if len(strs2) > 0 {
		res.nativeOS = strs2[0]
	}
	if len(strs2) > 1 {
		res.nativeLM = strs2[1]
	}
	if len(strs2) > 2 {
		res.domain = strs2[2]
	}
	return res, nil
}

// splitStrings splits null-terminated ASCII or UTF-16LE strings. absOff is the
// offset of b within the SMB message, used for unicode 2-byte alignment.
func splitStrings(b []byte, unicode bool, absOff int) []string {
	var out []string
	if !unicode {
		for _, p := range bytes.Split(b, []byte{0}) {
			out = append(out, string(p))
		}
		return trimEmptyTail(out)
	}
	if absOff%2 == 1 && len(b) > 0 {
		b = b[1:]
	}
	var cur []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			out = append(out, string(utf16.Decode(cur)))
			cur = nil
			continue
		}
		cur = append(cur, c)
	}
	if len(cur) > 0 {
		out = append(out, string(utf16.Decode(cur)))
	}
	return trimEmptyTail(out)
}

func trimEmptyTail(s []string) []string {
	for len(s) > 0 && s[len(s)-1] == "" {
		s = s[:len(s)-1]
	}
	return s
}

var sambaRe = regexp.MustCompile(`(?i)samba[ _-]?[0-9][0-9a-z.\-]*`)

// scanRaw finds "Samba x.y" in raw bytes, also when UTF-16 encoded.
func scanRaw(b ...[]byte) string {
	for _, x := range b {
		if m := sambaRe.Find(bytes.ReplaceAll(x, []byte{0}, nil)); m != nil {
			return string(m)
		}
	}
	return ""
}

// ------------------------------------------------------------------- main --

func probe(host string, port int, names []string) (found bool, err error) {
	fmt.Printf("[*] Trying %s:%d\n", host, port)
	for _, account := range []string{"", "guest"} {
		s, err := dial(host, port, names)
		if err != nil {
			return false, err
		}
		neg, err := negotiate(s)
		if err != nil {
			s.c.Close()
			return false, err
		}
		if account == "" {
			fmt.Printf("    dialect      : %s\n", neg.dialect)
			if neg.domain != "" {
				fmt.Printf("    domain       : %s\n", neg.domain)
			}
			if neg.server != "" {
				fmt.Printf("    server name  : %s\n", neg.server)
			}
		}
		st, err := sessionSetup(s, neg, account)
		s.c.Close()
		if err != nil {
			return false, err
		}
		label := "anonymous"
		if account != "" {
			label = "guest"
		}
		vlog("%s session setup status 0x%08x", label, st.status)
		ver := scanRaw([]byte(st.nativeLM), []byte(st.nativeOS), st.raw, neg.raw)
		if st.nativeOS != "" || st.nativeLM != "" || ver != "" {
			fmt.Printf("    native OS    : %s\n", st.nativeOS)
			fmt.Printf("    native LanMan: %s\n", st.nativeLM)
			if st.domain != "" {
				fmt.Printf("    primary dom  : %s\n", st.domain)
			}
			if ver != "" {
				fmt.Printf("\n[+] VERSION: %s\n", ver)
			} else {
				fmt.Printf("\n[+] Server: %s / %s (no Samba version string)\n", st.nativeOS, st.nativeLM)
			}
			return true, nil
		}
		fmt.Printf("    %s session setup gave no strings (status 0x%08x)\n", label, st.status)
	}
	return false, nil
}

func main() {
	ports := flag.String("p", "139,445", "comma-separated ports to try")
	t := flag.Int("t", 5, "timeout per operation in seconds")
	flag.BoolVar(&verbose, "v", false, "verbose: hex-dump SMB replies")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-p 139,445] [-t 5] [-v] <host>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	host := flag.Arg(0)
	timeout = time.Duration(*t) * time.Second

	// Hard global watchdog: never run longer than this, whatever happens.
	go func() {
		time.Sleep(timeout*12 + 5*time.Second)
		fmt.Fprintln(os.Stderr, "[-] global timeout reached, giving up")
		os.Exit(3)
	}()

	names := []string{"*SMBSERVER"}
	if nb, err := nodeStatus(host); err == nil && nb.server != "" {
		fmt.Printf("[*] NetBIOS name: %s  workgroup: %s\n", nb.server, nb.workgroup)
		names = []string{nb.server, "*SMBSERVER"}
	} else {
		vlog("NetBIOS node status: %v", err)
	}
	if ip := net.ParseIP(host); ip != nil {
		names = append(names, host)
	}

	for _, ps := range strings.Split(*ports, ",") {
		port, err := strconv.Atoi(strings.TrimSpace(ps))
		if err != nil {
			continue
		}
		found, err := probe(host, port, names)
		if found {
			os.Exit(0)
		}
		if err != nil {
			fmt.Printf("    failed: %v\n", err)
		}
	}
	fmt.Println("\n[-] No version found. If every port said SMB1 is disabled/refused,")
	fmt.Println("    the server is modern Samba/Windows (not Samba 2.x).")
	os.Exit(1)
}
