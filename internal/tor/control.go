package tor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

type BootstrapStatus struct {
	Phase    string
	Progress int
	Tag      string
}
type Circuit struct {
	ID              int
	Status          string
	Path            []string
	ExitFingerprint string
}

type ControlClient struct {
	Addr     string
	Password string
	Timeout  time.Duration
}

func (c *ControlClient) timeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return c.Timeout
	}
	return 10 * time.Second
}

func (c *ControlClient) command(ctx context.Context, cmd string) ([]string, error) {
	if c == nil || strings.TrimSpace(c.Addr) == "" {
		return nil, ErrTorControlUnavailable
	}
	d := net.Dialer{Timeout: c.timeout()}
	conn, err := d.DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return nil, fmt.Errorf("%w: dial", ErrTorControlUnavailable)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.timeout()))
	if _, err := fmt.Fprintf(conn, "AUTHENTICATE \"%s\"\r\n", strings.ReplaceAll(c.Password, `\`, `\\`)); err != nil {
		return nil, ErrTorControlUnavailable
	}
	lines, err := readControlReply(conn)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "250") {
		return nil, errors.New("tor: control authentication failed")
	}
	if _, err := fmt.Fprintf(conn, "%s\r\n", cmd); err != nil {
		return nil, ErrTorControlUnavailable
	}
	return readControlReply(conn)
}

func readControlReply(conn net.Conn) ([]string, error) {
	sc := bufio.NewScanner(ioLimitReader(conn, 64*1024))
	var lines []string
	for sc.Scan() {
		line := sc.Text()
		lines = append(lines, line)
		if strings.HasPrefix(line, "250 ") || strings.HasPrefix(line, "5") {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, ErrTorControlUnavailable
	}
	if len(lines) == 0 {
		return nil, ErrTorControlUnavailable
	}
	return lines, nil
}

func ioLimitReader(r interface{ Read([]byte) (int, error) }, n int64) interface{ Read([]byte) (int, error) } {
	return &limitedReader{r: r, n: n}
}

type limitedReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("tor: control response too large")
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

func (c *ControlClient) BootstrapPhase(ctx context.Context) (BootstrapStatus, error) {
	lines, err := c.command(ctx, "GETINFO status/bootstrap-phase")
	if err != nil {
		return BootstrapStatus{}, err
	}
	var st BootstrapStatus
	for _, l := range lines {
		if strings.Contains(l, "PROGRESS=") {
			rest := l[strings.Index(l, "PROGRESS=")+len("PROGRESS="):]
			fmt.Sscanf(rest, "%d", &st.Progress)
		}
		if strings.Contains(l, "TAG=") {
			rest := l[strings.Index(l, "TAG=")+len("TAG="):]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				st.Tag = strings.TrimRight(fields[0], `"`)
				st.Phase = st.Tag
			}
		}
	}
	return st, nil
}

func (c *ControlClient) CircuitStatus(ctx context.Context) ([]Circuit, error) {
	lines, err := c.command(ctx, "GETINFO circuit-status")
	if err != nil {
		return nil, err
	}
	var out []Circuit
	for _, l := range lines {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(l, "250+"), "250-"))
		if trimmed == "" || strings.HasPrefix(trimmed, "circuit-status=") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		var id int
		if _, err := fmt.Sscanf(fields[0], "%d", &id); err != nil {
			continue
		}
		circ := Circuit{ID: id, Status: fields[1]}
		for _, f := range fields[2:] {
			if strings.HasPrefix(f, "EXITFLAG=") {
				continue
			}
			if strings.HasPrefix(f, "$") && len(f) > 40 {
				circ.ExitFingerprint = f[1:41]
			}
		}
		out = append(out, circ)
	}
	return out, nil
}

func (c *ControlClient) NewNYM(ctx context.Context) error {
	lines, err := c.command(ctx, "SIGNAL NEWNYM")
	if err != nil {
		return err
	}
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "250") {
		return ErrTorControlUnavailable
	}
	return nil
}
