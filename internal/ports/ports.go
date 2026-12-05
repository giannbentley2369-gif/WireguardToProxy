package ports

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

const (
	MinPort = 1024
	MaxPort = 65535
)

type NoFreePortError struct{ Msg string }

func (e *NoFreePortError) Error() string { return e.Msg }

type PortValidationError struct{ Msg string }

func (e *PortValidationError) Error() string { return e.Msg }

type ProbeFunc func(port int) bool

func IsPortFree(port int, host string) bool {
	if host == "" {
		host = "127.0.0.1"
	}
	network := "tcp4"
	if strings.Contains(host, ":") {
		network = "tcp6"
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	ln, err := net.Listen(network, addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func PortProbe(host string) ProbeFunc {
	return func(port int) bool {
		return IsPortFree(port, host)
	}
}

type Allocator struct {
	Start    int
	End      int
	Reserved map[int]struct{}
	Probe    ProbeFunc
}

func NewAllocator(start, end int, reserved []int, probe ProbeFunc) (*Allocator, error) {
	if start < MinPort || start > end || end > MaxPort {
		return nil, fmt.Errorf("invalid port range %d-%d", start, end)
	}
	res := make(map[int]struct{}, len(reserved))
	for _, p := range reserved {
		res[p] = struct{}{}
	}
	if probe == nil {
		probe = func(p int) bool { return IsPortFree(p, "127.0.0.1") }
	}
	return &Allocator{
		Start:    start,
		End:      end,
		Reserved: res,
		Probe:    probe,
	}, nil
}

func (a *Allocator) Allocate(taken map[int]struct{}) (int, error) {
	for port := a.Start; port <= a.End; port++ {
		if _, ok := a.Reserved[port]; ok {
			continue
		}
		if _, ok := taken[port]; ok {
			continue
		}
		if a.Probe(port) {
			return port, nil
		}
	}
	return 0, &NoFreePortError{Msg: fmt.Sprintf("no free port left in the range %d-%d", a.Start, a.End)}
}

func (a *Allocator) ValidateOverride(port int, taken map[int]struct{}, current int) error {
	if port < MinPort || port > MaxPort {
		return &PortValidationError{Msg: fmt.Sprintf("port must be between %d and %d", MinPort, MaxPort)}
	}
	if _, ok := a.Reserved[port]; ok {
		return &PortValidationError{Msg: fmt.Sprintf("port %d is reserved (WebUI or upstream proxy)", port)}
	}
	if _, ok := taken[port]; ok {
		return &PortValidationError{Msg: fmt.Sprintf("port %d is already assigned to another proxy", port)}
	}
	if port != current && !a.Probe(port) {
		return &PortValidationError{Msg: fmt.Sprintf("port %d is in use by another program", port)}
	}
	return nil
}

func RepairPorts(assigned map[int64]int, alloc *Allocator, extraTaken map[int]struct{}) (map[int64]int, error) {
	blocked := make(map[int]struct{}, len(assigned)+len(extraTaken))
	for k := range extraTaken {
		blocked[k] = struct{}{}
	}
	ids := make([]int64, 0, len(assigned))
	for id, p := range assigned {
		ids = append(ids, id)
		blocked[p] = struct{}{}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	moves := make(map[int64]int)
	for _, id := range ids {
		port := assigned[id]
		if _, res := alloc.Reserved[port]; !res && alloc.Probe(port) {
			continue
		}
		newPort, err := alloc.Allocate(blocked)
		if err != nil {
			return moves, err
		}
		blocked[newPort] = struct{}{}
		moves[id] = newPort
	}
	return moves, nil
}

func ReservedPorts(webUIPort int, upstreamHost string, upstreamPort int) []int {
	out := []int{webUIPort}
	h := strings.ToLower(strings.TrimSpace(upstreamHost))
	if h == "127.0.0.1" || h == "localhost" || h == "::1" || strings.HasPrefix(h, "127.") {
		if upstreamPort != webUIPort && upstreamPort > 0 {
			out = append(out, upstreamPort)
		}
	}
	return out
}
